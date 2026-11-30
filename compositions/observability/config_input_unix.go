//go:build unix

package observability

import (
	"errors"
	"io"
	"os"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

func openIndependentConfiguration(path string, input io.Reader) (file *os.File, closeFile func() error, resultErr error) {
	source, ok := input.(*os.File)
	if !ok || source == nil {
		return nil, nil, errConfiguration
	}
	sourceInfo, err := source.Stat()
	if err != nil {
		return nil, nil, errConfiguration
	}
	sourceStat, ok := sourceInfo.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, nil, errConfiguration
	}
	// A FIFO must be opened without waiting for its writer. O_NOCTTY keeps a
	// selected terminal from becoming this process's controlling terminal.
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, nil, errConfiguration
	}
	restoreFD, originalFlags := -1, 0
	restore := func() error {
		if restoreFD < 0 {
			return nil
		}
		_, flagsErr := unix.FcntlInt(uintptr(restoreFD), unix.F_SETFL, originalFlags)
		return errors.Join(flagsErr, unix.Close(restoreFD))
	}
	defer func() {
		if resultErr != nil {
			var closeErr error
			if file != nil {
				closeErr = file.Close()
			} else {
				closeErr = unix.Close(fd)
			}
			resultErr = errors.Join(resultErr, closeErr, restore())
		}
	}()
	var settings syscall.Stat_t
	if err := syscall.Fstat(fd, &settings); err != nil {
		return nil, nil, errConfiguration
	}
	if sourceStat.Dev == settings.Dev && sourceStat.Ino == settings.Ino {
		return nil, nil, errConfiguration
	}
	// Unix multiplexing devices can expose one terminal queue under different
	// inodes (/dev/tty and the slave device). Device identity cannot prove two
	// character-device handles independent.
	if sourceInfo.Mode()&os.ModeCharDevice != 0 && settings.Mode&syscall.S_IFMT == syscall.S_IFCHR {
		return nil, nil, errConfiguration
	}
	if settings.Mode&syscall.S_IFMT != syscall.S_IFREG {
		originalFlags, err = unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
		if err != nil {
			return nil, nil, errConfiguration
		}
		if originalFlags&unix.O_NONBLOCK == 0 {
			// On Darwin, /dev/fd may duplicate a blocking open description.
			// Retain a handle to restore shared flags after the pollable file
			// has closed and joined its read.
			restoreFD, err = unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
			if err != nil {
				return nil, nil, errConfiguration
			}
			if err := unix.SetNonblock(fd, true); err != nil {
				return nil, nil, errConfiguration
			}
		}
	}
	file = os.NewFile(uintptr(fd), "telemetry-configuration")
	if file == nil {
		return nil, nil, errConfiguration
	}
	closeFile = sync.OnceValue(func() error {
		return errors.Join(file.Close(), restore())
	})
	return file, closeFile, nil
}
