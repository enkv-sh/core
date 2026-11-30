//go:build unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// full_only: false
func TestConfidentialSetTelemetryWaitCancellation(t *testing.T) {
	if mode := os.Getenv("ENKV_TELEMETRY_WAIT_CHILD"); mode != "" {
		args := []string{"--source", os.Getenv("ENKV_TELEMETRY_WAIT_SOURCE"), "--source-format", "json", "--name", "unchanged", "--telemetry-config", os.Getenv("ENKV_TELEMETRY_WAIT_FIFO"), "--json"}
		if mode == "signal" {
			os.Exit(runSet(args, os.Stdin, os.Stdout, os.Stderr))
		}
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()
		os.Exit(runSetContext(ctx, args, os.Stdin, os.Stdout, os.Stderr))
	}
	for _, mode := range []string{"signal", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			path, _, _, _ := setCommandPreparedSource(t)
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var declaration struct{ Generated string }
			if json.Unmarshal(before, &declaration) != nil {
				t.Fatal("source fixture")
			}
			generatedPath := filepath.Join(filepath.Dir(path), declaration.Generated)
			generatedBefore, err := os.ReadFile(generatedPath)
			if err != nil {
				t.Fatal(err)
			}
			settings := filepath.Join(t.TempDir(), "settings.fifo")
			if err := unix.Mkfifo(settings, 0600); err != nil {
				t.Fatal(err)
			}
			keeper, err := unix.Open(settings, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			writerFD, err := unix.Open(settings, unix.O_WRONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
			if err != nil {
				if closeErr := unix.Close(keeper); closeErr != nil {
					t.Error("FIFO reader cleanup", closeErr)
				}
				t.Fatal(err)
			}
			writer := os.NewFile(uintptr(writerFD), "settings FIFO writer")
			defer closeCommandTestFile(t, writer)
			if err := unix.Close(keeper); err != nil {
				t.Fatal(err)
			}
			input, inputWriter, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer closeCommandTestFile(t, input)
			defer closeCommandTestFile(t, inputWriter)
			const secret = "synthetic confidential input"
			if _, err := inputWriter.WriteString(secret); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestConfidentialSetTelemetryWaitCancellation$")
			child.Env = append(os.Environ(), "ENKV_TELEMETRY_WAIT_CHILD="+mode, "ENKV_TELEMETRY_WAIT_SOURCE="+path, "ENKV_TELEMETRY_WAIT_FIFO="+settings, "ENKV_LOG_LEVEL=", "OTEL_SERVICE_NAME=", "OTEL_RESOURCE_ATTRIBUTES=")
			child.Stdin = input
			var out, diagnostic bytes.Buffer
			child.Stdout, child.Stderr = &out, &diagnostic
			if err := child.Start(); err != nil {
				t.Fatal(err)
			}
			joined := false
			defer func() {
				if !joined {
					cancel()
					if err := child.Wait(); err != nil {
						var exit *exec.ExitError
						if !errors.As(err, &exit) {
							t.Error("telemetry child cleanup", err)
							return
						}
						status, ok := exit.Sys().(syscall.WaitStatus)
						killed := ok && status.Signaled() && status.Signal() == syscall.SIGKILL
						refused := ok && status.Exited() && status.ExitStatus() == 2
						if !killed && !refused {
							t.Error("unexpected telemetry child cleanup exit", err)
						}
					}
				}
			}()
			started := time.Now()
			for {
				_, err = writer.WriteString(`{"schema_version":`)
				if err == nil {
					break
				}
				if !errors.Is(err, unix.EPIPE) || time.Since(started) > 3*time.Second {
					t.Fatal("installed command did not acquire settings FIFO", err)
				}
				time.Sleep(time.Millisecond)
			}
			if mode == "signal" {
				if err := child.Process.Signal(os.Interrupt); err != nil {
					t.Fatal(err)
				}
			}
			waitErr := child.Wait()
			joined = true
			var exit *exec.ExitError
			if !errors.As(waitErr, &exit) || exit.ExitCode() != 2 || ctx.Err() != nil {
				t.Fatal("telemetry wait did not join under command cancellation", waitErr, ctx.Err(), diagnostic.String())
			}
			var result struct {
				State    string                 `json:"state_result"`
				Identity struct{ Stage string } `json:"request_identity"`
			}
			if json.Unmarshal(out.Bytes(), &result) != nil || result.State != "refused" || result.Identity.Stage != "dispatch" || !strings.Contains(diagnostic.String(), "telemetry configuration refused") || bytes.Contains(out.Bytes(), []byte(secret)) || bytes.Contains(diagnostic.Bytes(), []byte(secret)) {
				t.Fatal("cancelled telemetry wait lost its safe dispatch refusal")
			}
			remaining := make([]byte, len(secret))
			if _, err := io.ReadFull(input, remaining); err != nil || string(remaining) != secret {
				t.Fatal("telemetry wait consumed confidential input", err)
			}
			after, readErr := os.ReadFile(path)
			generatedAfter, generatedErr := os.ReadFile(generatedPath)
			if readErr != nil || generatedErr != nil || !bytes.Equal(before, after) || !bytes.Equal(generatedBefore, generatedAfter) {
				t.Fatal("telemetry cancellation changed source pair")
			}
		})
	}
}
