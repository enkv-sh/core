//go:build darwin

package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func setNativeTerminal(t *testing.T) (*os.File, string) {
	t.Helper()
	fd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	master := os.NewFile(uintptr(fd), "set-terminal-master")
	t.Cleanup(func() { _ = master.Close() })
	if err := unix.IoctlSetInt(fd, unix.TIOCPTYGRANT, 0); err != nil {
		t.Fatal(err)
	}
	if err := unix.IoctlSetInt(fd, unix.TIOCPTYUNLK, 0); err != nil {
		t.Fatal(err)
	}
	helper := filepath.Join(t.TempDir(), "terminal-name")
	build := exec.CommandContext(t.Context(), "cc", "-Wall", "-Wextra", "-Werror", "-o", helper, "../../../../providers/aws/testdata/terminal_name.c")
	if body, err := build.CombinedOutput(); err != nil {
		t.Fatalf("terminal helper build failed %v %s", err, body)
	}
	command := exec.CommandContext(t.Context(), helper)
	command.ExtraFiles = []*os.File{master}
	name, err := command.Output()
	if err != nil || len(name) < 1 || len(name) >= 128 || !filepath.IsAbs(string(name)) || bytes.IndexByte(name, 0) >= 0 {
		t.Fatal("terminal slave identity unavailable", err)
	}
	return master, string(name)
}

func setNativeTerminalModes(file *os.File) (*unix.Termios, error) {
	raw, err := file.SyscallConn()
	if err != nil {
		return nil, err
	}
	var modes *unix.Termios
	var ioctlErr error
	err = raw.Control(func(fd uintptr) { modes, ioctlErr = unix.IoctlGetTermios(int(fd), unix.TIOCGETA) })
	if err != nil {
		return nil, err
	}
	return modes, ioctlErr
}

func setNativeSetTerminalModes(file *os.File, modes *unix.Termios) error {
	raw, err := file.SyscallConn()
	if err != nil {
		return err
	}
	var ioctlErr error
	err = raw.Control(func(fd uintptr) { ioctlErr = unix.IoctlSetTermios(int(fd), unix.TIOCSETA, modes) })
	if err != nil {
		return err
	}
	return ioctlErr
}
