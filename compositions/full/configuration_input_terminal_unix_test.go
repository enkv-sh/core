//go:build darwin || linux

package compositionfull

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"reflect"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const configurationTerminalChild = "ENKV_TEST_CONFIGURATION_INPUT_TERMINAL"

// full_only: false
func TestConfigurationInputFileTerminalRestore(t *testing.T) {
	if role := os.Getenv(configurationTerminalChild); role != "" {
		configurationInputTerminalChild(t, role)
		return
	}
	for _, test := range []struct {
		name       string
		access     int
		background bool
	}{
		{"read-write", os.O_RDWR, false},
		{"read-only", os.O_RDONLY, false},
		{"background", os.O_RDONLY, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			master, path := configurationInputTestTerminal(t)
			input, err := os.OpenFile(path, test.access|syscall.O_NOCTTY, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := input.Close(); err != nil {
					t.Error("inherited input cleanup", err)
				}
			}()
			before, err := configurationInputTerminalState(int(input.Fd()))
			if err != nil {
				t.Fatal(err)
			}
			before.Lflag |= unix.ECHO | unix.ICANON
			before.Lflag &^= unix.ISIG
			if err := configurationInputSetTerminalState(int(input.Fd()), before); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestConfigurationInputFileTerminalRestore$", "-test.v")
			role := "foreground"
			if test.background {
				role = "background"
			}
			command.Env = append(os.Environ(), configurationTerminalChild+"="+role)
			command.Stdin = input
			command.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
			drained := make(chan error, 1)
			if err := master.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			go func() { _, err := io.Copy(io.Discard, master); drained <- err }()
			defer func() {
				if err := master.SetReadDeadline(time.Now()); err != nil {
					t.Error(err)
				}
				if err := <-drained; err != nil && !os.IsTimeout(err) && !errors.Is(err, unix.EIO) {
					t.Error("terminal output drain", err)
				}
			}()
			var output bytes.Buffer
			command.Stdout = &output
			command.Stderr = &output
			if err := command.Run(); err != nil {
				t.Fatalf("terminal child did not restore its resources: %v %s", err, output.Bytes())
			}
			// The child verifies modes and flags before its session ends.
			// Session-leader exit can revoke the parent's slave handle.

		})
	}
}

func configurationInputTerminalChild(t *testing.T, role string) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	before, err := configurationInputTerminalState(int(os.Stdin.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	flags := configurationInputFlags(t, os.Stdin)
	input, err := NewConfigurationInputFile(ctx, os.Stdin, false)
	terminal, _ := input.(*configurationTerminalFile)
	if err != nil || terminal == nil {
		t.Fatal("terminal acquisition", err)
	}
	if err := terminal.Begin(ctx); err != nil {
		t.Fatal("terminal begin", err)
	}
	changed, err := configurationInputTerminalState(int(os.Stdin.Fd()))
	if err != nil || changed.Lflag&unix.ECHO != 0 || changed.Lflag&unix.ICANON != 0 || changed.Lflag&unix.ISIG == 0 {
		t.Fatal("private modes were not active", err)
	}
	if err := terminal.WritePublic(ctx, []byte("public prompt")); err != nil {
		t.Fatal("input terminal write", err)
	}
	if role == "background" {
		stops := make(chan os.Signal, 8)
		signal.Notify(stops, syscall.SIGTTOU)
		defer signal.Stop(stops)
		keeper := exec.CommandContext(ctx, "/bin/sleep", "2")
		keeper.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if err := keeper.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := keeper.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
				t.Error(err)
			}
			if err := keeper.Wait(); err != nil {
				var exit *exec.ExitError
				if !errors.As(err, &exit) {
					t.Error(err)
				}
			}
		}()
		if err := unix.IoctlSetPointerInt(int(os.Stdin.Fd()), unix.TIOCSPGRP, keeper.Process.Pid); err != nil {
			t.Fatal("terminal foreground handoff", err)
		}
		var body [1]byte
		if _, err := terminal.ReadContext(ctx, body[:]); err == nil {
			t.Fatal("background reader accepted input")
		}
	}
	if err := input.Close(); err != nil {
		t.Fatal("terminal cleanup", err)
	}
	after, err := configurationInputTerminalState(int(os.Stdin.Fd()))
	if err != nil || !reflect.DeepEqual(before, after) || configurationInputFlags(t, os.Stdin) != flags {
		t.Fatal("terminal cleanup changed original modes or flags", err)
	}
}
