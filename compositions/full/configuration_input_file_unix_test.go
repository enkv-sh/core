//go:build darwin || linux

package compositionfull

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	privatecrypto "enkv.sh/crypto"
	"golang.org/x/sys/unix"
)

func configurationInputPipe(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	fds := []int{-1, -1}
	if err := unix.Pipe(fds); err != nil {
		t.Fatal(err)
	}
	reader, writer := os.NewFile(uintptr(fds[0]), "inherited pipe"), os.NewFile(uintptr(fds[1]), "retained pipe writer")
	t.Cleanup(func() {
		for _, file := range []*os.File{reader, writer} {
			if err := file.Close(); err != nil {
				t.Error("pipe peer cleanup", err)
			}
		}
	})
	return reader, writer
}

func configurationInputFlags(t *testing.T, file *os.File) int {
	t.Helper()
	raw, err := file.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	flags := -1
	var inspectErr error
	err = raw.Control(func(fd uintptr) { flags, inspectErr = unix.FcntlInt(fd, unix.F_GETFL, 0) })
	if err != nil || inspectErr != nil {
		t.Fatal("descriptor status unavailable", err, inspectErr)
	}
	return flags
}

func configurationInputReadStarted(t *testing.T, owner *configurationInputFile) {
	t.Helper()
	limit := time.NewTimer(5 * time.Second)
	defer limit.Stop()
	for {
		owner.mu.Lock()
		started := owner.file != nil
		owner.mu.Unlock()
		if started {
			return
		}
		select {
		case <-limit.C:
			t.Fatal("native input acquisition did not start")
		case <-time.After(time.Millisecond):
		}
	}
}

// full_only: false
func TestConfigurationInputFilePipeCancellation(t *testing.T) {
	for _, ending := range []string{"cancel", "deadline", "close"} {
		t.Run(ending, func(t *testing.T) {
			reader, _ := configurationInputPipe(t)
			before := configurationInputFlags(t, reader)
			if before&unix.O_NONBLOCK != 0 {
				t.Fatal("fixture must reproduce a blocking inherited descriptor")
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			input, err := NewConfigurationInputFile(ctx, reader, false)
			_, terminal := input.(privatecrypto.ConfigurationInputTerminal)
			if err != nil || terminal {
				t.Fatal("pipe acquisition", err)
			}
			owner := input.(*configurationInputFile)
			if n, err := input.Read(nil); n != 0 || err != nil {
				t.Fatal("empty read changed input admission", n, err)
			}
			if configurationInputFlags(t, reader) != before {
				t.Fatal("constructor changed descriptor flags before admission")
			}
			readCtx := ctx
			var stop context.CancelFunc
			if ending == "deadline" {
				readCtx, stop = context.WithTimeout(ctx, 50*time.Millisecond)
				defer stop()
			}
			done := make(chan error, 1)
			go func() {
				body := make([]byte, 1)
				_, readErr := owner.ReadContext(readCtx, body)
				clear(body)
				done <- readErr
			}()
			configurationInputReadStarted(t, owner)
			if configurationInputFlags(t, reader)&unix.O_NONBLOCK == 0 {
				t.Fatal("inherited pipe did not become pollable")
			}
			switch ending {
			case "cancel":
				cancel()
			case "close":
				if err := input.Close(); err != nil {
					t.Fatal("native close", err)
				}
			}
			select {
			case err := <-done:
				if err == nil || ending == "cancel" && !errors.Is(err, context.Canceled) || ending == "deadline" && !errors.Is(err, context.DeadlineExceeded) {
					t.Fatal("native cancellation lost cause", err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("native read remained blocked with its writer open")
			}
			if err := input.Close(); err != nil {
				t.Fatal("native cleanup", err)
			}
			if configurationInputFlags(t, reader) != before {
				t.Fatal("native cleanup did not restore exact inherited flags")
			}
		})
	}
}

// full_only: false
func TestConfigurationInputFileProbeDeadlineDoesNotCloseInput(t *testing.T) {
	reader, writer := configurationInputPipe(t)
	before := configurationInputFlags(t, reader)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	input, err := NewConfigurationInputFile(ctx, reader, false)
	if err != nil {
		t.Fatal(err)
	}
	owner := input.(*configurationInputFile)
	probe, stop := context.WithTimeout(ctx, 25*time.Millisecond)
	_, err = owner.ReadContext(probe, make([]byte, 1))
	stop()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("probe deadline did not interrupt native read", err)
	}
	expected := []byte{0, 255, '\n'}
	if _, err := writer.Write(expected); err != nil {
		t.Fatal(err)
	}
	actual := make([]byte, len(expected))
	if _, err := io.ReadFull(owner, actual); err != nil || !bytes.Equal(actual, expected) {
		t.Fatal("short probe closed input or changed later bytes", err)
	}
	var closes sync.WaitGroup
	for range 8 {
		closes.Add(1)
		go func() {
			defer closes.Done()
			if err := owner.Close(); err != nil {
				t.Error("idempotent cleanup", err)
			}
		}()
	}
	closes.Wait()
	if configurationInputFlags(t, reader) != before {
		t.Fatal("probe owner did not restore inherited flags")
	}
}

// full_only: false
func TestConfigurationInputFilePreservesFileBytes(t *testing.T) {
	for _, expected := range [][]byte{nil, {0, 255, '\n'}, []byte("hello\n\n")} {
		t.Run(string(rune('a'+len(expected))), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "input")
			if err := os.WriteFile(path, expected, 0600); err != nil {
				t.Fatal(err)
			}
			reader, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := reader.Close(); err != nil {
					t.Error("inherited input cleanup", err)
				}
			}()
			flags := configurationInputFlags(t, reader)
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			input, err := NewConfigurationInputFile(ctx, reader, false)
			_, terminal := input.(privatecrypto.ConfigurationInputTerminal)
			if err != nil || terminal {
				t.Fatal("file became interactive", err)
			}
			actual, err := io.ReadAll(input)
			if err != nil || !bytes.Equal(actual, expected) {
				t.Fatal("file bytes changed", err)
			}
			if err := input.Close(); err != nil {
				t.Fatal(err)
			}
			if configurationInputFlags(t, reader) != flags {
				t.Fatal("file flags changed or inherited descriptor closed")
			}
		})
	}
}

// full_only: false
func TestConfigurationInputFileNonpollableDevicesAndOwnership(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	for _, name := range []string{"/dev/null", "/dev/zero"} {
		t.Run(name, func(t *testing.T) {
			original, err := os.Open(name)
			if err != nil {
				t.Fatal(err)
			}
			input, err := NewConfigurationInputFile(ctx, original, true)
			if err != nil {
				t.Fatal(err)
			}
			if _, terminal := input.(interface{ Begin(context.Context) error }); terminal {
				t.Fatal("nonterminal acquired interactive methods")
			}
			body := make([]byte, 17)
			n, err := input.Read(body)
			if name == "/dev/null" {
				if n != 0 || err != io.EOF {
					t.Fatal("null device did not preserve empty EOF", n, err)
				}
			} else if n != len(body) || err != nil || !bytes.Equal(body, make([]byte, len(body))) {
				t.Fatal("zero device did not preserve its exact bounded bytes", n, err)
			}
			if configurationInputFlags(t, original)&unix.O_NONBLOCK == 0 {
				t.Fatal("device descriptor is not nonblocking")
			}
			if err := input.Close(); err != nil {
				t.Fatal(err)
			}
			if _, err := original.Stat(); !errors.Is(err, os.ErrClosed) {
				t.Fatal("owned original remained open", err)
			}
			if err := input.Close(); err != nil {
				t.Fatal("owned original closed more than once", err)
			}
		})
	}
	original, err := os.Open("/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	input, err := NewConfigurationInputFile(ctx, original, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := input.Close(); err != nil {
		t.Fatal("unread owner cleanup", err)
	}
	if _, err := original.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatal("unread owned original remained open", err)
	}
}
