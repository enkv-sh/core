//go:build unix

package observability

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// full_only: false
func TestConfidentialConfigurationSourceIndependence(t *testing.T) {
	const body = `{"schema_version":1,"logs":{"level":"off"}}`
	directory := t.TempDir()
	settings := filepath.Join(directory, "settings.json")
	if err := os.WriteFile(settings, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	for _, condition := range []string{"regular-independent", "unknown-input", "same-file", "descriptor", "pipe-alias", "independent-pipe", "fifo-alias", "idle-fifo", "defaults"} {
		t.Run(condition, func(t *testing.T) {
			input, err := os.CreateTemp(directory, "confidential")
			if err != nil {
				t.Fatal(err)
			}
			closeInput := configurationTestClose(t, input)
			selected := settings
			var source io.Reader = input
			var settingsOwner *os.File
			accepted := condition == "regular-independent" || condition == "defaults" || condition == "independent-pipe"
			switch condition {
			case "unknown-input":
				source = strings.NewReader(body)
			case "same-file":
				closeInput()
				input, err = os.Open(settings)
				if err != nil {
					t.Fatal(err)
				}
				configurationTestClose(t, input)
				source = input
			case "descriptor":
				if _, err := input.WriteString(body); err != nil {
					t.Fatal(err)
				}
				if _, err := input.Seek(0, io.SeekStart); err != nil {
					t.Fatal(err)
				}
				selected = fmt.Sprintf("/dev/fd/%d", input.Fd())
			case "pipe-alias", "independent-pipe":
				read, write, err := os.Pipe()
				if err != nil {
					t.Fatal(err)
				}
				configurationTestClose(t, read)
				closeWrite := configurationTestClose(t, write)
				if _, err := write.WriteString(body); err != nil {
					t.Fatal(err)
				}
				closeWrite()
				if condition == "pipe-alias" {
					source = read
				}
				selected = fmt.Sprintf("/dev/fd/%d", read.Fd())
				settingsOwner = read
			case "idle-fifo", "fifo-alias":
				selected = filepath.Join(directory, condition)
				if err := unix.Mkfifo(selected, 0600); err != nil {
					t.Fatal(err)
				}
				if condition == "fifo-alias" {
					fd, err := unix.Open(selected, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
					if err != nil {
						t.Fatal(err)
					}
					read := os.NewFile(uintptr(fd), "FIFO input")
					configurationTestClose(t, read)
					source = read
				}
			case "defaults":
				selected, source = "", strings.NewReader(body)
			}
			native, identifiable := source.(*os.File)
			flags := 0
			if identifiable {
				flags = configurationTestInputFlags(t, native)
			}
			settingsFlags := 0
			if settingsOwner != nil {
				settingsFlags = configurationTestInputFlags(t, settingsOwner)
			}
			started := time.Now()
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			resolved, err := LoadForConfidentialInput(ctx, selected, Options{}, source)
			if (err == nil) != accepted || accepted && resolved.LogLevel != Off && condition != "defaults" {
				t.Fatal("configuration source admission differs", err)
			}
			if settingsOwner != nil && configurationTestInputFlags(t, settingsOwner) != settingsFlags {
				t.Fatal("telemetry did not restore the independent settings descriptor flags")
			}
			if identifiable && configurationTestInputFlags(t, native) != flags {
				t.Fatal("telemetry acquisition changed confidential descriptor flags")
			}
			if (condition == "idle-fifo" || condition == "fifo-alias") && time.Since(started) > time.Second {
				t.Fatal("FIFO acquisition waited for its writer")
			}
			if condition == "descriptor" {
				remaining, err := io.ReadAll(input)
				if err != nil || string(remaining) != body {
					t.Fatal("descriptor alias consumed input")
				}
			}
			if condition == "unknown-input" || condition == "defaults" {
				remaining, err := io.ReadAll(source)
				if err != nil || string(remaining) != body {
					t.Fatal("configuration setup consumed opaque input")
				}
			}
		})
	}
}

// full_only: false
func TestConfidentialConfigurationControllingTerminalAliases(t *testing.T) {
	master, slavePath := configurationTestTerminal(t)
	slave, err := os.OpenFile(slavePath, os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	configurationTestClose(t, slave)
	if err := configurationTestTerminalModes(int(slave.Fd())); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestConfidentialConfigurationControllingTerminalChild$")
	command.Env = append(os.Environ(), "ENKV_TELEMETRY_TERMINAL_CHILD="+slavePath)
	command.Stdin = slave
	command.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	ready, readyWriter, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	configurationTestClose(t, ready)
	configurationTestClose(t, readyWriter)
	gate, gateWriter, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	configurationTestClose(t, gate)
	configurationTestClose(t, gateWriter)
	command.ExtraFiles = []*os.File{readyWriter, gate}
	var output bytes.Buffer
	command.Stdout, command.Stderr = &output, &output
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	joined := false
	defer func() {
		if !joined {
			cancel()
			if err := command.Wait(); err != nil && ctx.Err() == nil {
				t.Error("terminal child cleanup", err)
			}
		}
	}()
	var signal [1]byte
	if _, err := io.ReadFull(ready, signal[:]); err != nil || signal[0] != 1 {
		t.Fatal("controlling-terminal child did not reach input gate", err)
	}
	const body = `{"schema_version":1,"logs":{"level":"off"}}`
	if _, err := master.Write([]byte(body)); err != nil {
		t.Fatal(err)
	}
	if _, err := gateWriter.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	err = command.Wait()
	joined = true
	if err != nil {
		t.Fatalf("controlling terminal aliases failed: %v\n%s", err, output.Bytes())
	}
}

// full_only: false
func TestConfidentialConfigurationControllingTerminalChild(t *testing.T) {
	path := os.Getenv("ENKV_TELEMETRY_TERMINAL_CHILD")
	if path == "" {
		return
	}
	ready := os.NewFile(3, "ready")
	gate := os.NewFile(4, "gate")
	configurationTestClose(t, ready)
	configurationTestClose(t, gate)
	if _, err := ready.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	var signal [1]byte
	if _, err := io.ReadFull(gate, signal[:]); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for _, alias := range []string{path, "/dev/tty", "/dev/stdin"} {
		if _, err := LoadForConfidentialInput(ctx, alias, Options{}, os.Stdin); err == nil {
			t.Fatal("terminal alias was read as settings")
		}
	}
	if err := os.Stdin.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		// The inherited terminal may not be pollable. The parent already sent
		// the complete synthetic bytes and keeps the master open.
		if !os.IsTimeout(err) && err != os.ErrNoDeadline {
			t.Fatal(err)
		}
	}
	const expected = `{"schema_version":1,"logs":{"level":"off"}}`
	got := make([]byte, len(expected))
	if _, err := io.ReadFull(os.Stdin, got); err != nil || string(got) != expected {
		t.Fatal("terminal telemetry admission consumed confidential bytes", err)
	}
}

func configurationTestInputFlags(t *testing.T, file *os.File) int {
	t.Helper()
	raw, err := file.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var flags int
	var inspectErr error
	if err := raw.Control(func(fd uintptr) { flags, inspectErr = unix.FcntlInt(fd, unix.F_GETFL, 0) }); err != nil || inspectErr != nil {
		t.Fatal("input descriptor flags", err, inspectErr)
	}
	return flags
}

// full_only: false
func TestConfidentialConfigurationReadCancellation(t *testing.T) {
	for _, condition := range []string{"cancel", "cancel-pipe", "deadline", "complete"} {
		t.Run(condition, func(t *testing.T) {
			path := ""
			var writer, settingsOwner *os.File
			settingsFlags := 0
			if condition == "cancel-pipe" {
				read, write, err := os.Pipe()
				if err != nil {
					t.Fatal(err)
				}
				settingsOwner, writer = read, write
				configurationTestClose(t, read)
				path = fmt.Sprintf("/dev/fd/%d", read.Fd())
				settingsFlags = configurationTestInputFlags(t, read)
			} else {
				path = filepath.Join(t.TempDir(), "settings.fifo")
				if err := unix.Mkfifo(path, 0600); err != nil {
					t.Fatal(err)
				}
				keeper, err := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
				if err != nil {
					t.Fatal(err)
				}
				writerFD, err := unix.Open(path, unix.O_WRONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
				if err != nil {
					closeErr := unix.Close(keeper)
					t.Fatal(errors.Join(err, closeErr))
				}
				writer = os.NewFile(uintptr(writerFD), "telemetry FIFO writer")
				if err := unix.Close(keeper); err != nil {
					t.Fatal(err)
				}
			}
			closeWriter := configurationTestClose(t, writer)
			input, err := os.CreateTemp(t.TempDir(), "confidential")
			if err != nil {
				t.Fatal(err)
			}
			configurationTestClose(t, input)
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				_, err := LoadForConfidentialInput(ctx, path, Options{}, input)
				done <- err
			}()
			// A successful write after closing the keeper proves that the
			// loader has opened the FIFO. The partial JSON keeps its read open.
			started := time.Now()
			for {
				_, err = writer.WriteString(`{"schema_version":`)
				if err == nil {
					break
				}
				if !errors.Is(err, unix.EPIPE) || time.Since(started) > time.Second {
					cancel()
					closeWriter()
					select {
					case <-done:
					case <-time.After(time.Second):
					}
					t.Fatal("loader did not acquire the independent FIFO", err)
				}
				time.Sleep(time.Millisecond)
			}
			observerFD, err := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			configurationTestClose(t, os.NewFile(uintptr(observerFD), "FIFO observer"))
			// The prefix must leave the queue before cancellation. This
			// establishes that the loader entered its read and now waits
			// with its writer still open.
			for {
				descriptor := []unix.PollFd{{Fd: int32(observerFD), Events: unix.POLLIN}}
				n, err := unix.Poll(descriptor, 0)
				if err != nil {
					t.Fatal(err)
				}
				if n == 0 {
					break
				}
				if time.Since(started) > time.Second {
					t.Fatal("loader did not consume the initial settings prefix")
				}
				time.Sleep(time.Millisecond)
			}

			switch condition {
			case "complete":
				if _, err := writer.WriteString(`1,"logs":{"level":"off"}}`); err != nil {
					t.Fatal(err)
				}
				closeWriter()
			case "cancel", "cancel-pipe":
				cancel()
			}
			select {
			case err := <-done:
				if (err == nil) != (condition == "complete") {
					t.Fatal("FIFO terminal result differs", err)
				}
			case <-time.After(2500 * time.Millisecond):
				// Close the test writer only after recording failure. This
				// permits bounded cleanup of a failing reader.
				closeWriter()
				select {
				case <-done:
				case <-time.After(time.Second):
				}
				t.Fatal("telemetry read did not join while its writer remained open", ctx.Err())
			}
			if settingsOwner != nil && configurationTestInputFlags(t, settingsOwner) != settingsFlags {
				t.Fatal("cancelled telemetry read did not restore settings descriptor flags")
			}

		})
	}
}

func configurationTestClose(t *testing.T, file *os.File) func() {
	t.Helper()
	closeFile := sync.OnceFunc(func() {
		t.Helper()
		if err := file.Close(); err != nil {
			t.Error("configuration test file close", err)
		}
	})
	t.Cleanup(closeFile)
	return closeFile
}
