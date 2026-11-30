//go:build darwin

package compositionfull

import (
	"bytes"
	"golang.org/x/sys/unix"
	"unsafe"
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
	var path [1024]byte // Darwin MAXPATHLEN and PATH_MAX from sys/syslimits.h.
	_, _, errno := unix.Syscall(unix.SYS_FCNTL, uintptr(fd), unix.F_GETPATH, uintptr(unsafe.Pointer(&path[0])))
	if errno != 0 {
		return -1, errno
	}
	end := bytes.IndexByte(path[:], 0)
	if end <= 0 || path[0] != '/' {
		return -1, errConfigurationInputFile
	}
	return unix.Open(string(path[:end]), unix.O_WRONLY|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOCTTY, 0)
}

// The final ioctls must run on a locked thread with SIGTTOU blocked.
// Darwin sigset_t is uint32. The XNU sigprocmask syscall takes set pointers.
func configurationInputBlockOutputSignal() (func() error, error) {
	block := uint32(1) << uint(unix.SIGTTOU-1)
	var original uint32
	_, _, errno := unix.RawSyscall(unix.SYS_SIGPROCMASK, 1, uintptr(unsafe.Pointer(&block)), uintptr(unsafe.Pointer(&original)))
	if errno != 0 {
		return nil, errno
	}
	return func() error {
		_, _, errno := unix.RawSyscall(unix.SYS_SIGPROCMASK, 3, uintptr(unsafe.Pointer(&original)), 0)
		if errno != 0 {
			return errno
		}
		return nil
	}, nil
}
