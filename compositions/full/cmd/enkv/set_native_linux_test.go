//go:build linux

package main

import (
	"fmt"
	"os"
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
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	number, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	return master, fmt.Sprintf("/dev/pts/%d", number)
}

func setNativeTerminalModes(file *os.File) (*unix.Termios, error) {
	raw, err := file.SyscallConn()
	if err != nil {
		return nil, err
	}
	var modes *unix.Termios
	var ioctlErr error
	err = raw.Control(func(fd uintptr) { modes, ioctlErr = unix.IoctlGetTermios(int(fd), unix.TCGETS) })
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
	err = raw.Control(func(fd uintptr) { ioctlErr = unix.IoctlSetTermios(int(fd), unix.TCSETS, modes) })
	if err != nil {
		return err
	}
	return ioctlErr
}
