//go:build darwin

package observability

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func configurationTestTerminal(t *testing.T) (*os.File, string) {
	t.Helper()
	fd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	master := os.NewFile(uintptr(fd), "test terminal master")
	t.Cleanup(func() { master.Close() })
	if err := unix.IoctlSetInt(fd, unix.TIOCPTYGRANT, 0); err != nil {
		t.Fatal(err)
	}
	if err := unix.IoctlSetInt(fd, unix.TIOCPTYUNLK, 0); err != nil {
		t.Fatal(err)
	}
	helper := filepath.Join(t.TempDir(), "terminal-name")
	build := exec.CommandContext(t.Context(), "cc", "-Wall", "-Wextra", "-Werror", "-o", helper, "../../providers/aws/testdata/terminal_name.c")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("terminal-name helper build: %v\n%s", err, output)
	}
	query := exec.CommandContext(t.Context(), helper)
	query.ExtraFiles = []*os.File{master}
	name, err := query.Output()
	if err != nil || len(name) == 0 || len(name) >= 128 || !filepath.IsAbs(string(name)) || bytes.IndexByte(name, 0) >= 0 {
		t.Fatal("terminal slave name unavailable", err)
	}
	return master, string(name)
}

func configurationTestTerminalModes(fd int) error {
	modes, err := unix.IoctlGetTermios(fd, unix.TIOCGETA)
	if err != nil {
		return err
	}
	modes.Lflag &^= unix.ICANON | unix.ECHO
	modes.Cc[unix.VMIN], modes.Cc[unix.VTIME] = 1, 0
	return unix.IoctlSetTermios(fd, unix.TIOCSETA, modes)
}
