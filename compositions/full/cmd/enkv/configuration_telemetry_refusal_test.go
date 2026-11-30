package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"enkv.sh/compositions/configuration"
	compositionfull "enkv.sh/compositions/full"
)

func closeCommandTestFile(t *testing.T, file *os.File) {
	t.Helper()
	if err := file.Close(); err != nil {
		t.Error("test file cleanup", err)
	}
}

// full_only: false
func TestRecognizedConfigurationTelemetrySetupRefusalsReturnOneJSONResult(t *testing.T) {
	for _, command := range []struct{ name, operation, sourceOption string }{
		{"init", "initialize-empty-domain", "--source"},
		{"apply", "apply-declaration", "--source"},
		{"plan", "compare-public-configuration", "--trusted"},
		{"set", "set-confidential", "--source"},
	} {
		for _, condition := range []string{"invalid-log-level", "missing-configuration", "unavailable-directory", "input-close-failure"} {
			if condition == "input-close-failure" && command.name != "set" {
				continue
			}
			t.Run(command.name+"/"+condition, func(t *testing.T) {
				for _, name := range []string{"ENKV_LOG_LEVEL", "OTEL_SERVICE_NAME", "OTEL_RESOURCE_ATTRIBUTES"} {
					t.Setenv(name, "")
				}
				directory := t.TempDir()
				path := filepath.Join(directory, "private-source-sentinel.json")
				formatOption := "--source-format"
				if command.sourceOption == "--trusted" {
					formatOption = "--trusted-format"
				}
				args := []string{"--json", command.sourceOption, path, formatOption, "json"}
				if command.name == "set" {
					args = append(args, "--name", "entry", "--confidential=true")
				}
				message := "telemetry configuration refused"
				switch condition {
				case "invalid-log-level", "input-close-failure":
					args = append(args, "--log-level", "private-log-level-sentinel")
				case "missing-configuration":
					args = append(args, "--telemetry-config", filepath.Join(directory, "private-telemetry-sentinel.json"))
				case "unavailable-directory":
					working := filepath.Join(directory, "working")
					if err := os.Mkdir(working, 0700); err != nil {
						t.Fatal(err)
					}
					t.Chdir(working)
					t.Setenv("PWD", "")
					// Exceed both the native getcwd buffer and Go's 1,024-byte
					// parent-walk limit. Relative syscalls avoid Getwd during setup.
					for depth := 0; depth < 350; depth++ {
						if err := os.Mkdir("nested-directory", 0700); err != nil {
							t.Fatal(err)
						}
						if err := syscall.Chdir("nested-directory"); err != nil {
							t.Fatal(err)
						}
					}
					if _, err := os.Getwd(); err == nil {
						t.Fatal("deep current directory did not establish the intended setup failure")
					}
					message = "application directory is unavailable"
				}
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				input := &setCommandInput{}
				if condition == "input-close-failure" {
					input.closeErr = errors.New("private-close-error-sentinel")
				}
				var out, diagnostic bytes.Buffer
				var code int
				switch command.name {
				case "init":
					code = runInitWithInitializer(ctx, args, &out, &diagnostic, func(context.Context, string, configuration.Format) (compositionfull.InitializationResult, error) {
						t.Fatal("telemetry setup failure entered initialization")
						return compositionfull.InitializationResult{}, nil
					})
				case "apply":
					code = runApplyContext(ctx, args, &out, &diagnostic)
				case "plan":
					code = runPlanContext(ctx, args, &out, &diagnostic)
				case "set":
					code = runSetWithSetter(ctx, args, input, &out, &diagnostic, func(context.Context, string, configuration.Format, string, io.ReadCloser, compositionfull.SetOptions) (*compositionfull.SetResult, error) {
						t.Fatal("telemetry setup failure entered confidential preparation")
						return nil, nil
					})
					if input.reads != 0 || input.closes != 1 {
						t.Error("telemetry refusal lost unread input ownership")
					}
				}
				if code != 2 || !strings.Contains(diagnostic.String(), message) || strings.Contains(diagnostic.String(), "requires --") {
					t.Errorf("setup refusal lost its owning diagnostic: code=%d, diagnostic=%q", code, diagnostic.String())
				}
				var result struct {
					Schema      string `json:"schema"`
					Operation   string `json:"operation_kind"`
					OperationID string `json:"operation_id"`
					State       string `json:"state_result"`
					Identity    struct {
						Schema, Stage, Code string
						OperationID         string `json:"operation_id"`
					} `json:"request_identity"`
					Replay        string `json:"replay_identity"`
					Receipt       string `json:"receipt_hex"`
					CommitUnknown bool   `json:"commit_may_have_occurred"`
				}
				if err := json.Unmarshal(out.Bytes(), &result); err != nil {
					t.Fatal("telemetry setup failure did not return one JSON result", err)
				}
				id, err := hex.DecodeString(result.OperationID)
				if err != nil || len(id) != 32 || bytes.Equal(id, make([]byte, 32)) {
					t.Error("telemetry refusal lost operation correlation")
				}
				if result.Schema != "ProductResult/v1" || result.Operation != command.operation || result.State != "refused" || result.Identity.Schema != "PreAdmissionRequestIdentity/v1" || result.Identity.OperationID != result.OperationID || result.Identity.Stage != "dispatch" || result.Identity.Code == "" || result.Replay != "none" || result.Receipt != "" || result.CommitUnknown {
					t.Error("telemetry failure lost safe operation-specific refusal")
				}
				for _, forbidden := range []string{path, "private-log-level-sentinel", "private-telemetry-sentinel", "private-close-error-sentinel"} {
					if bytes.Contains(out.Bytes(), []byte(forbidden)) || bytes.Contains(diagnostic.Bytes(), []byte(forbidden)) {
						t.Error("private setup input escaped refusal")
					}
				}
			})
		}
	}
}

// full_only: false
func TestConfidentialSetTelemetrySourceAliases(t *testing.T) {
	for _, condition := range []string{"same-file", "hard-link", "symbolic-link", "descriptor", "pipe"} {
		t.Run(condition, func(t *testing.T) {
			t.Setenv("ENKV_LOG_LEVEL", "")
			t.Setenv("OTEL_SERVICE_NAME", "")
			t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "")
			source, _, _, _ := setCommandPreparedSource(t)
			before, err := os.ReadFile(source)
			if err != nil {
				t.Fatal(err)
			}
			var declaration struct{ Generated string }
			if json.Unmarshal(before, &declaration) != nil {
				t.Fatal("source fixture")
			}
			generatedPath := filepath.Join(filepath.Dir(source), declaration.Generated)
			generatedBefore, err := os.ReadFile(generatedPath)
			if err != nil {
				t.Fatal(err)
			}
			body := []byte(`{"schema_version":1,"logs":{"level":"off"}}`)
			settings := filepath.Join(t.TempDir(), "settings.json")
			if err := os.WriteFile(settings, body, 0600); err != nil {
				t.Fatal(err)
			}
			input, err := os.Open(settings)
			if err != nil {
				t.Fatal(err)
			}
			inputOwned := true
			defer func() {
				if inputOwned {
					closeCommandTestFile(t, input)
				}
			}()
			selected := settings
			switch condition {
			case "hard-link", "symbolic-link":
				selected = filepath.Join(filepath.Dir(settings), "settings-alias.json")
				link := os.Link
				if condition == "symbolic-link" {
					link = os.Symlink
				}
				if err := link(settings, selected); err != nil {
					t.Fatal(err)
				}
			case "descriptor":
				selected = fmt.Sprintf("/dev/fd/%d", input.Fd())
			case "pipe":
				inputOwned = false
				if err := input.Close(); err != nil {
					t.Fatal(err)
				}
				reader, writer, err := os.Pipe()
				if err != nil {
					t.Fatal(err)
				}
				input = reader
				inputOwned = true
				defer func() {
					if writer != nil {
						closeCommandTestFile(t, writer)
					}
				}()
				if _, err := writer.Write(body); err != nil {
					t.Fatal(err)
				}
				closeErr := writer.Close()
				writer = nil
				if closeErr != nil {
					t.Fatal(closeErr)
				}
				selected = fmt.Sprintf("/dev/fd/%d", input.Fd())
			}
			duplicate, err := syscall.Dup(int(input.Fd()))
			if err != nil {
				t.Fatal(err)
			}
			observer := os.NewFile(uintptr(duplicate), "input-observer")
			defer closeCommandTestFile(t, observer)
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			called := false
			var out, diagnostic bytes.Buffer
			inputOwned = false
			code := runSetWithSetter(ctx, []string{"--source", source, "--source-format", "json", "--name", "entry", "--telemetry-config", selected, "--json"}, input, &out, &diagnostic,
				func(context.Context, string, configuration.Format, string, io.ReadCloser, compositionfull.SetOptions) (*compositionfull.SetResult, error) {
					called = true
					return compositionfull.NewSetRefusal(true)
				})
			remaining, err := io.ReadAll(observer)
			if err != nil || !bytes.Equal(remaining, body) {
				t.Errorf("telemetry consumed confidential input: remaining=%d expected=%d error=%v", len(remaining), len(body), err)
			}
			if called || code != 2 || !strings.Contains(diagnostic.String(), "telemetry configuration refused") {
				t.Errorf("alias reached setter or lost safe refusal: called=%t code=%d", called, code)
			}
			var result struct {
				State    string                 `json:"state_result"`
				Identity struct{ Stage string } `json:"request_identity"`
			}
			if json.Unmarshal(out.Bytes(), &result) != nil || result.State != "refused" || result.Identity.Stage != "dispatch" {
				t.Error("alias refusal lost dispatch result")
			}
			after, err := os.ReadFile(source)
			generatedAfter, generatedErr := os.ReadFile(generatedPath)
			if err != nil || generatedErr != nil || !bytes.Equal(before, after) || !bytes.Equal(generatedBefore, generatedAfter) {
				t.Fatal("telemetry refusal changed source pair")
			}
		})
	}
}

// full_only: false
func TestConfidentialSetIndependentTelemetryConfiguration(t *testing.T) {
	for _, condition := range []string{"independent", "default", "opaque-input", "plain-control"} {
		t.Run(condition, func(t *testing.T) {
			for _, name := range []string{"ENKV_LOG_LEVEL", "OTEL_SERVICE_NAME", "OTEL_RESOURCE_ATTRIBUTES"} {
				t.Setenv(name, "")
			}
			settings := filepath.Join(t.TempDir(), "settings.json")
			if err := os.WriteFile(settings, []byte(`{"schema_version":1,"logs":{"level":"off"}}`), 0600); err != nil {
				t.Fatal(err)
			}
			file, err := os.CreateTemp(t.TempDir(), "input")
			if err != nil {
				t.Fatal(err)
			}
			ownedFile := file
			defer func() {
				if ownedFile != nil {
					closeCommandTestFile(t, ownedFile)
				}
			}()
			var input io.ReadCloser = file
			args := []string{"--source", filepath.Join(t.TempDir(), "configuration.json"), "--source-format", "json", "--name", "entry", "--json"}
			switch condition {
			case "default":
				input = &setCommandInput{}
			case "opaque-input":
				input = &setCommandInput{}
				args = append(args, "--telemetry-config", settings)
			case "plain-control":
				ownedFile = nil
				if err := file.Close(); err != nil {
					t.Fatal(err)
				}
				file, err = os.Open(settings)
				if err != nil {
					t.Fatal(err)
				}
				ownedFile = file
				input = file
				args = append(args, "--telemetry-config", settings, "--confidential=false")
			default:
				args = append(args, "--telemetry-config", settings)
			}
			called := false
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			var out, diagnostic bytes.Buffer
			if input == file {
				ownedFile = nil
			}
			code := runSetWithSetter(ctx, args, input, &out, &diagnostic,
				func(_ context.Context, _ string, _ configuration.Format, _ string, owned io.ReadCloser, options compositionfull.SetOptions) (*compositionfull.SetResult, error) {
					called = true
					if err := owned.Close(); err != nil {
						t.Fatal(err)
					}
					return compositionfull.NewSetRefusal(options.Confidential)
				})
			if code != 2 || called != (condition != "opaque-input") || strings.Contains(diagnostic.String(), "telemetry configuration refused") != (condition == "opaque-input") {
				t.Fatal("independent telemetry path differs", called, code, diagnostic.String())
			}
			if opaque, ok := input.(*setCommandInput); ok && (opaque.reads != 0 || opaque.closes != 1) {
				t.Fatal("opaque input ownership differs", opaque.reads, opaque.closes)
			}
		})
	}
}
