//go:build darwin

package compositionfull

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func configurationInputTestTerminal(t *testing.T) (*os.File, string) {
	t.Helper()
	fd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	master := os.NewFile(uintptr(fd), "configuration input test master")
	t.Cleanup(func() {
		if err := master.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := unix.IoctlSetInt(fd, unix.TIOCPTYGRANT, 0); err != nil {
		t.Fatal(err)
	}
	if err := unix.IoctlSetInt(fd, unix.TIOCPTYUNLK, 0); err != nil {
		t.Fatal(err)
	}
	helper := filepath.Join(t.TempDir(), "terminal-name")
	build := exec.CommandContext(t.Context(), "cc", "-Wall", "-Wextra", "-Werror", "-o", helper, "../../providers/aws/testdata/terminal_name.c")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("terminal helper build: %v %s", err, output)
	}
	command := exec.CommandContext(t.Context(), helper)
	command.ExtraFiles = []*os.File{master}
	name, err := command.Output()
	if err != nil || len(name) == 0 || len(name) >= 128 || !filepath.IsAbs(string(name)) || bytes.IndexByte(name, 0) >= 0 {
		t.Fatal("terminal helper result", err)
	}
	return master, string(name)
}
