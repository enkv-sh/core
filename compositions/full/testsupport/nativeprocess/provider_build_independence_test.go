package nativeprocess

import (
	"bytes"
	"debug/buildinfo"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"enkv.sh/core/contract"
	observer "enkv.sh/core/testsupport/nativeprocess"
)

type sdkBuildQualification struct {
	SchemaVersion int               `json:"schema_version"`
	Module        string            `json:"module"`
	Versions      []sdkBuildVersion `json:"versions"`
}
type sdkBuildVersion struct {
	Version  string `json:"version"`
	Sum      string `json:"sum"`
	GoModSum string `json:"go_mod_sum"`
}

func loadSDKBuildQualification(t *testing.T, root string) (sdkBuildQualification, []byte) {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(root, "providers/aws/testdata/sdk-build-qualification.json"))
	if err != nil || len(body) > 8192 {
		t.Fatal("provider SDK qualification input unavailable", err)
	}
	var selected sdkBuildQualification
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&selected); err != nil {
		t.Fatal("provider SDK qualification input invalid", err)
	}
	if decoder.Decode(new(any)) != io.EOF || selected.SchemaVersion != 1 || selected.Module == "" || strings.ContainsAny(selected.Module, " \t\r\n@") || len(selected.Versions) != 2 || selected.Versions[0].Version == selected.Versions[1].Version {
		t.Fatal("provider SDK qualification must select one exact two-version experiment")
	}
	for _, version := range selected.Versions {
		if !strings.HasPrefix(version.Version, "v") || strings.ContainsAny(version.Version, " \t\r\n@") {
			t.Fatal("provider SDK qualification version invalid")
		}
		for _, sum := range []string{version.Sum, version.GoModSum} {
			raw, err := base64.StdEncoding.Strict().DecodeString(strings.TrimPrefix(sum, "h1:"))
			if !strings.HasPrefix(sum, "h1:") || err != nil || len(raw) != 32 {
				t.Fatal("provider SDK qualification checksum invalid")
			}
		}
	}
	return selected, body
}

func sdkBuildSelectVersion(t *testing.T, root, modfile, module, version string) {
	t.Helper()
	command := exec.CommandContext(t.Context(), "go", "mod", "edit", "-modfile="+modfile, "-require="+module+"@"+version)
	command.Dir = filepath.Join(root, "compositions/full")
	command.Env = append(os.Environ(), "GOWORK=off", "GOTOOLCHAIN=local", "GOPROXY=off", "GOSUMDB=off")
	if body, err := command.CombinedOutput(); err != nil {
		t.Fatalf("select qualified private SDK version: %v\n%s", err, body)
	}
}

func sdkBuildChecksums(t *testing.T, original []byte, selected sdkBuildQualification) []byte {
	t.Helper()
	result := bytes.Clone(original)
	for _, version := range selected.Versions {
		for _, row := range [][2]string{{version.Version, version.Sum}, {version.Version + "/go.mod", version.GoModSum}} {
			prefix := selected.Module + " " + row[0] + " "
			expected := prefix + row[1]
			found := false
			for line := range strings.SplitSeq(string(result), "\n") {
				if strings.HasPrefix(line, prefix) {
					if found || line != expected {
						t.Fatal("private SDK checksum conflicts with qualified provider input")
					}
					found = true
				}
			}
			if !found {
				if len(result) != 0 && result[len(result)-1] != '\n' {
					t.Fatal("private SDK checksum file is not line terminated")
				}
				result = append(result, []byte(expected+"\n")...)
			}
		}
	}
	return result
}

// full_only: false
func TestCompatibleSDKBuildsReusePersistedProviderCells(t *testing.T) {
	t.Setenv("GOPROXY", "off")
	t.Setenv("GOSUMDB", "off")
	root, private := nativeRepository(t), t.TempDir()
	retained := os.Getenv("ENKV_PROVIDER_BUILD_EVIDENCE_DIRECTORY")
	evidence := map[string]any{"schema": "provider-build-reuse/v1", "test": t.Name(), "builds": map[string]any{}, "cells": map[string]any{}}
	writeEvidence := func(name string, body []byte) {
		t.Helper()
		if retained == "" {
			return
		}
		if len(body) > 32<<20 {
			t.Fatal("provider build evidence exceeds bound")
		}
		file, err := os.OpenFile(filepath.Join(retained, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		_, writeErr := file.Write(body)
		closeErr := file.Close()
		if writeErr != nil || closeErr != nil {
			t.Fatal("retain provider build evidence", writeErr, closeErr)
		}
	}
	if retained != "" {
		info, err := os.Lstat(retained)
		if err != nil || !filepath.IsAbs(retained) || !info.IsDir() {
			t.Fatal("provider build evidence requires an absolute existing directory", err)
		}
		t.Cleanup(func() {
			evidence["failed"] = t.Failed()
			body, err := json.MarshalIndent(evidence, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			writeEvidence("summary.json", append(body, '\n'))
		})
	}
	overlay, err := observer.BuildOverlay(root, filepath.Join(private, "overlay"))
	if err != nil {
		t.Fatal(err)
	}
	if retained != "" {
		body, err := os.ReadFile(overlay.Manifest)
		if err != nil {
			t.Fatal(err)
		}
		writeEvidence("observer-sources.json", body)
	}
	baseline := filepath.Join(private, "baseline")
	args := nativeGoArguments("build", "-mod=readonly", "-tags=netgo", "-trimpath", "-buildvcs=false", "-overlay="+overlay.Path, "-ldflags="+nativePluginLinkerFlags(), "-o", baseline, "./cmd/enkv")
	prepare := exec.Command("go", args...)
	prepare.Dir = filepath.Join(root, "compositions/full")
	currentModule := prepareNativeModule(t, root, prepare, filepath.Join(private, "current.mod"))
	qualification, qualificationBody := loadSDKBuildQualification(t, root)
	evidence["qualification"] = map[string]any{"module": qualification.Module, "versions": qualification.Versions, "input_sha256": fmt.Sprintf("%x", contract.Hash(qualificationBody))}
	writeEvidence("sdk-build-qualification.json", qualificationBody)
	// The copied starting graph deliberately already selects the second patch.
	// The provider's explicit pair remains independent of a production pin update.
	sdkBuildSelectVersion(t, root, currentModule, qualification.Module, qualification.Versions[1].Version)
	currentManifest, err := os.ReadFile(currentModule)
	if err != nil {
		t.Fatal(err)
	}
	currentSum, err := os.ReadFile(strings.TrimSuffix(currentModule, ".mod") + ".sum")
	if err != nil {
		t.Fatal(err)
	}
	sums := sdkBuildChecksums(t, currentSum, qualification)
	baselineModule := baseline + ".mod"
	patched := filepath.Join(private, "patched")
	patchedModule := patched + ".mod"
	for i, module := range []string{baselineModule, patchedModule} {
		if err := os.WriteFile(module, currentManifest, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(strings.TrimSuffix(module, ".mod")+".sum", sums, 0600); err != nil {
			t.Fatal(err)
		}
		sdkBuildSelectVersion(t, root, module, qualification.Module, qualification.Versions[i].Version)
	}
	if after, err := os.ReadFile(currentModule); err != nil || !bytes.Equal(after, currentManifest) {
		t.Fatal("qualification changed the copied starting module graph", err)
	}
	evidence["starting_graph"] = map[string]any{"selected_version": qualification.Versions[1].Version, "unchanged": true}
	writeEvidence("starting.mod", currentManifest)

	nativeGeneratedGoCaptured(t, root, "compositions/full", baselineModule, args...)
	args[len(args)-2] = patched
	nativeGeneratedGoCaptured(t, root, "compositions/full", patchedModule, args...)
	digests := make([]contract.ID, 2)
	var baselineDependencies map[string]string
	for i, binary := range []string{baseline, patched} {
		nativeRequireRaceMode(t, binary)
		body, err := os.ReadFile(binary)
		if err != nil {
			t.Fatal(err)
		}
		digests[i] = contract.Hash(body)
		evidence["builds"].(map[string]any)[filepath.Base(binary)] = map[string]any{"sha256": hex.EncodeToString(digests[i][:]), "length": len(body), "sdk": qualification.Versions[i].Version}
		info, err := buildinfo.ReadFile(binary)
		if err != nil {
			t.Fatal(err)
		}
		want := qualification.Versions[i].Version
		found := false
		dependencies := make(map[string]string)
		for _, dependency := range info.Deps {
			if dependency.Path == qualification.Module {
				found = dependency.Version == want && dependency.Sum == qualification.Versions[i].Sum && dependency.Replace == nil
				continue
			}
			value := dependency.Version + "\x00" + dependency.Sum
			if dependency.Replace != nil {
				value += "\x00" + dependency.Replace.Path + "\x00" + dependency.Replace.Version + "\x00" + dependency.Replace.Sum
			}
			dependencies[dependency.Path] = value
		}
		if !found {
			t.Fatalf("actual executable does not contain SDK %s", want)
		}
		if i == 0 {
			baselineDependencies = dependencies
		} else if !reflect.DeepEqual(baselineDependencies, dependencies) {
			t.Fatal("compatible patch fixture changed another dependency")
		}
		t.Logf("build=%s sdk=%s executable_sha256=%x", filepath.Base(binary), want, digests[i])
		if retained != "" {
			module := []string{baselineModule, patchedModule}[i]
			for _, suffix := range []string{".mod", ".sum"} {
				body, err := os.ReadFile(strings.TrimSuffix(module, ".mod") + suffix)
				if err != nil {
					t.Fatal(err)
				}
				writeEvidence(filepath.Base(binary)+suffix, body)
			}
			writeEvidence(filepath.Base(binary)+"-modules.json", nativeGeneratedGoCaptured(t, root, "compositions/full", module, "list", "-mod=readonly", "-m", "-json", "all"))
			list := nativeGoArguments("list", "-mod=readonly", "-deps", "-json", "-tags=netgo", "-overlay="+overlay.Path, "./cmd/enkv")
			writeEvidence(filepath.Base(binary)+"-packages.json", nativeGeneratedGoCaptured(t, root, "compositions/full", module, list...))
		}
	}
	if digests[0] == digests[1] {
		t.Fatal("actual compatible SDK builds have equal executable evidence")
	}
	for _, family := range []string{"aws", "gcp"} {
		t.Run(family, func(t *testing.T) {
			s := newWorkflowServer(t, family, false)
			path := filepath.Join(t.TempDir(), "configuration.json")
			if err := os.WriteFile(path, workflowSetup(t, s, false), 0600); err != nil {
				t.Fatal(err)
			}
			created := workflowResult(t, workflowRun(t, s, baseline, "init", observer.Policy{}, nil, "init", "--source", path, "--source-format", "json", "--json"), "success")
			pair := workflowReadPair(t, path)
			head, stored := workflowHead(t, s)
			selectedRoot := workflowRoot(t, s, head)
			for _, binary := range []string{baseline, patched} {
				child := workflowRun(t, s, binary, "retry", observer.Policy{NoKMS: true}, nil, "init", "--source", path, "--source-format", "json", "--json")
				if child.code != 0 {
					t.Logf("retry public result: %s; diagnostic: %s", child.out, child.diagnostic)
				}
				resumed := workflowResult(t, child, "exact-resume")
				workflowGETOnly(t, child)
				afterHead, afterStored := workflowHead(t, s)
				if resumed.Receipt != created.Receipt || stored.etag != afterStored.etag || !bytes.Equal(stored.body, afterStored.body) || !reflect.DeepEqual(selectedRoot, workflowRoot(t, s, afterHead)) {
					t.Fatal("compatible actual build changed the persisted cell, selected state, or receipt")
				}
				workflowUnchanged(t, path, pair)
			}
			d := pair.descriptor
			ids := map[string]contract.ID{"domain": d.DomainID, "store": d.StoreID, "coordinates": d.CoordinateID, "non_body": d.NonBodyID, "trust": d.TrustID, "interpretation": d.InterpretationID, "trust_interpretation": d.TrustInterpretationID, "compatibility": d.CompatibilityID, "crypto": d.CryptoSupportID, "root": head.Core.Root.Digest, "head": contract.Hash(stored.body)}
			cell := map[string]any{"baseline_reopen": "exact-resume", "patched_reopen": "exact-resume", "get_only": true, "unchanged": true}
			for name, id := range ids {
				cell[name] = hex.EncodeToString(id[:])
			}
			evidence["cells"].(map[string]any)[family] = cell
			t.Logf("family=%s domain=%x store=%x coordinates=%x non_body=%x trust=%x interpretation=%x trust_interpretation=%x compatibility=%x crypto=%x root=%x head=%x", family,
				d.DomainID, d.StoreID, d.CoordinateID, d.NonBodyID, d.TrustID, d.InterpretationID, d.TrustInterpretationID, d.CompatibilityID, d.CryptoSupportID, head.Core.Root.Digest, contract.Hash(stored.body))
		})
	}
}
