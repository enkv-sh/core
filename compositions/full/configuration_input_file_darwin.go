//go:build darwin && cgo

package compositionfull

/*
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <sys/syslimits.h>

static int configuration_input_path(int fd, char *path) {
 if (fcntl(fd, F_GETPATH, path) == -1) return errno;
 return 0;
}

static int configuration_input_block_output(sigset_t *original) {
 sigset_t block;
 if (sigemptyset(&block) == -1) return errno;
 if (sigaddset(&block, SIGTTOU) == -1) return errno;
 return pthread_sigmask(SIG_BLOCK, &block, original);
}

static int configuration_input_restore_signals(const sigset_t *original) {
 return pthread_sigmask(SIG_SETMASK, original, NULL);
}
*/
import "C"

import (
	"bytes"
	"unsafe"

	"golang.org/x/sys/unix"
)

func configurationInputTerminalState(fd int) (*unix.Termios, error) {
	return unix.IoctlGetTermios(fd, unix.TIOCGETA)
}
func configurationInputSetTerminalState(fd int, state *unix.Termios) error {
	return unix.IoctlSetTermios(fd, unix.TIOCSETA, state)
}
func configurationInputFlush(fd int) error {
	return unix.IoctlSetPointerInt(fd, unix.TIOCFLUSH, 1)
}

// The local fcntl(2) contract supplies a MAXPATHLEN buffer for F_GETPATH.
// Reopen only a descriptor-derived path and authenticate the opened vnode.
func configurationInputWriteDescriptor(fd int) (int, error) {
	var path [C.PATH_MAX]byte
	if code := C.configuration_input_path(C.int(fd), (*C.char)(unsafe.Pointer(&path[0]))); code != 0 {
		return -1, unix.Errno(code)
	}
	end := bytes.IndexByte(path[:], 0)
	if end <= 0 || path[0] != '/' {
		return -1, errConfigurationInputFile
	}
	return unix.Open(string(path[:end]), unix.O_WRONLY|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOCTTY, 0)
}

// The final ioctls must run on a locked thread with SIGTTOU blocked.
func configurationInputBlockOutputSignal() (func() error, error) {
	var original C.sigset_t
	if code := C.configuration_input_block_output(&original); code != 0 {
		return nil, unix.Errno(code)
	}
	return func() error {
		if code := C.configuration_input_restore_signals(&original); code != 0 {
			return unix.Errno(code)
		}
		return nil
	}, nil
}
