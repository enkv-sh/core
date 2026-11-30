//go:build darwin || linux

package compositionfull

import (
	"context"
	privatecrypto "enkv.sh/crypto"
	"errors"
	"io"
	"os"
	"runtime"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

var errConfigurationInputFile = errors.New("configuration input descriptor unavailable")

// NewConfigurationInputFile acquires a duplicate only when the admitted consumer
// starts reading. On success, takeOwnership also transfers the original file.
// The caller must give that owner exclusive use of the shared open description.
func NewConfigurationInputFile(ctx context.Context, original *os.File, takeOwnership bool) (io.ReadCloser, error) {
	if ctx == nil || original == nil || ctx.Err() != nil {
		return nil, errConfigurationInputFile
	}
	if _, finite := ctx.Deadline(); !finite {
		return nil, errConfigurationInputFile
	}
	info, err := original.Stat()
	if err != nil {
		return nil, err
	}
	raw, err := original.SyscallConn()
	if err != nil {
		return nil, err
	}
	terminal := false
	var inspectErr error
	if err := raw.Control(func(fd uintptr) {
		_, inspectErr = configurationInputTerminalState(int(fd))
		terminal = inspectErr == nil
	}); err != nil {
		return nil, err
	}
	if inspectErr != nil && !errors.Is(inspectErr, unix.ENOTTY) && !errors.Is(inspectErr, unix.ENODEV) && !errors.Is(inspectErr, unix.EINVAL) {
		return nil, inspectErr
	}
	owner := &configurationInputFile{ctx: ctx, original: raw, expected: info, terminal: terminal, writeFD: -1}
	if takeOwnership {
		owner.ownedOriginal = original
	}
	if terminal {
		return &configurationTerminalFile{owner}, nil
	}
	return owner, nil
}

type configurationTerminalFile struct{ *configurationInputFile }

var _ privatecrypto.ConfigurationInputTerminal = (*configurationTerminalFile)(nil)

type configurationInputFile struct {
	ownedOriginal *os.File
	ctx           context.Context
	original      syscall.RawConn
	expected      os.FileInfo
	terminal      bool

	mu        sync.Mutex
	readMu    sync.Mutex
	writeMu   sync.Mutex
	active    sync.WaitGroup
	file      *os.File
	flags     int
	restore   bool
	modes     *unix.Termios
	writeFD   int
	pollable  bool
	closed    bool
	closeOnce sync.Once
	closeErr  error
}

func (o *configurationInputFile) openLocked() (resultErr error) {
	if o.closed || o.ctx.Err() != nil {
		return errConfigurationInputFile
	}
	if o.file != nil {
		return nil
	}
	fd := -1
	var setupErr error
	controlErr := o.original.Control(func(original uintptr) {
		o.flags, setupErr = unix.FcntlInt(original, unix.F_GETFL, 0)
		if setupErr != nil {
			return
		}
		fd, setupErr = unix.FcntlInt(original, unix.F_DUPFD_CLOEXEC, 0)
		if setupErr == nil && !o.expected.Mode().IsRegular() {
			setupErr = unix.SetNonblock(fd, true)
			o.restore = true
		}
	})
	if fd < 0 {
		return errors.Join(controlErr, setupErr)
	}
	o.file = os.NewFile(uintptr(fd), "configuration input")
	if o.file == nil {
		return errors.Join(unix.Close(fd), controlErr, setupErr, errConfigurationInputFile)
	}
	if err := errors.Join(controlErr, setupErr); err != nil {
		return err
	}
	info, err := o.file.Stat()
	if err != nil || !os.SameFile(info, o.expected) {
		return errors.Join(err, errConfigurationInputFile)
	}
	if !info.Mode().IsRegular() {
		deadline, _ := o.ctx.Deadline()
		if err := o.file.SetReadDeadline(deadline); err != nil {
			if !errors.Is(err, os.ErrNoDeadline) {
				return err
			}
		} else {
			o.pollable = true
		}
	}
	return nil
}

func configurationInputForeground(fd int) error {
	group, err := unix.IoctlGetInt(fd, unix.TIOCGPGRP)
	if err != nil || group != unix.Getpgrp() {
		return errors.Join(err, errConfigurationInputFile)
	}
	return nil
}

func (o *configurationTerminalFile) Begin(ctx context.Context) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if ctx == nil || ctx.Err() != nil || !o.terminal || o.modes != nil {
		return errConfigurationInputFile
	}
	if err := o.openLocked(); err != nil {
		return err
	}
	var setupErr error
	controlErr := o.original.Control(func(fd uintptr) {
		if setupErr = configurationInputForeground(int(fd)); setupErr != nil {
			return
		}
		var modes *unix.Termios
		modes, setupErr = configurationInputTerminalState(int(fd))
		if setupErr != nil {
			return
		}
		o.writeFD, setupErr = configurationInputWriteDescriptor(int(fd))
		if setupErr != nil {
			return
		}
		var originalStat, writeStat unix.Stat_t
		if setupErr = unix.Fstat(int(fd), &originalStat); setupErr != nil {
			return
		}
		if setupErr = unix.Fstat(o.writeFD, &writeStat); setupErr != nil {
			return
		}
		if originalStat.Dev != writeStat.Dev || originalStat.Ino != writeStat.Ino || originalStat.Rdev != writeStat.Rdev {
			setupErr = errConfigurationInputFile
			return
		}
		o.modes = modes
		private := *modes
		private.Iflag &^= unix.IGNBRK | unix.BRKINT | unix.PARMRK | unix.ISTRIP | unix.INLCR | unix.IGNCR | unix.ICRNL | unix.IXON
		private.Lflag &^= unix.ECHO | unix.ECHONL | unix.ICANON | unix.IEXTEN
		private.Lflag |= unix.ISIG
		// ISIG preserves terminal-generated Ctrl+C and job-control signals.
		private.Cflag &^= unix.CSIZE | unix.PARENB
		private.Cflag |= unix.CS8
		private.Cc[unix.VMIN], private.Cc[unix.VTIME] = 1, 0
		setupErr = configurationInputSetTerminalState(int(fd), &private)
	})
	return errors.Join(controlErr, setupErr)
}

func (o *configurationInputFile) operation() (*os.File, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.openLocked(); err != nil {
		return nil, err
	}
	if o.modes != nil {
		var foregroundErr error
		controlErr := o.original.Control(func(fd uintptr) { foregroundErr = configurationInputForeground(int(fd)) })
		if err := errors.Join(controlErr, foregroundErr); err != nil {
			return nil, err
		}
	}
	o.active.Add(1)
	return o.file, nil
}

func configurationInputDeadline(ctx context.Context, file *os.File, write bool) (func() error, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, errConfigurationInputFile
	}
	deadline, finite := ctx.Deadline()
	if !finite {
		return nil, errConfigurationInputFile
	}
	set := file.SetReadDeadline
	if write {
		set = file.SetWriteDeadline
	}
	if err := set(deadline); err != nil {
		return nil, err
	}
	joined := make(chan struct{})
	var wakeErr error
	stop := context.AfterFunc(ctx, func() {
		defer close(joined)
		wakeErr = set(time.Now())
	})
	return func() error {
		if !stop() {
			<-joined
		}
		return wakeErr
	}, nil
}

func (o *configurationInputFile) Read(body []byte) (int, error) {
	return o.ReadContext(o.ctx, body)
}

func (o *configurationInputFile) ReadContext(ctx context.Context, body []byte) (n int, resultErr error) {
	if len(body) == 0 {
		return 0, nil
	}
	o.readMu.Lock()
	defer o.readMu.Unlock()
	file, err := o.operation()
	if err != nil {
		return 0, err
	}
	defer o.active.Done()
	if o.expected.Mode().IsRegular() {
		if ctx == nil || ctx.Err() != nil {
			return 0, errConfigurationInputFile
		}
		return file.Read(body)
	}
	if !o.pollable {
		return o.readNonpollable(ctx, file, body)
	}
	finish, err := configurationInputDeadline(ctx, file, false)
	if err != nil {
		return 0, err
	}
	defer func() {
		if wakeErr := finish(); wakeErr != nil {
			resultErr = errors.Join(resultErr, wakeErr)
		}
	}()
	n, err = file.Read(body)
	if ctx.Err() != nil {
		err = errors.Join(err, ctx.Err())
	} else if errors.Is(err, os.ErrDeadlineExceeded) {
		err = errors.Join(err, context.DeadlineExceeded)
	}
	return n, err
}

// Some immediately readable devices cannot enter the runtime poller.
// Keep their descriptor nonblocking and hold RawConn custody through each
// bounded poll/read, so Close cannot release its number to another owner.
func (o *configurationInputFile) readNonpollable(ctx context.Context, file *os.File, body []byte) (n int, resultErr error) {
	if ctx == nil {
		return 0, errConfigurationInputFile
	}
	deadline, finite := ctx.Deadline()
	if !finite {
		return 0, errConfigurationInputFile
	}
	raw, err := file.SyscallConn()
	if err != nil {
		return 0, err
	}
	controlErr := raw.Control(func(fd uintptr) {
		for {
			o.mu.Lock()
			closed := o.closed
			o.mu.Unlock()
			if closed || ctx.Err() != nil {
				resultErr = errors.Join(errConfigurationInputFile, ctx.Err())
				return
			}
			remaining := time.Until(deadline)
			if remaining <= 0 {
				resultErr = context.DeadlineExceeded
				return
			}
			wait := min(remaining, 50*time.Millisecond)
			ready, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, int((wait+time.Millisecond-1)/time.Millisecond))
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if err != nil {
				resultErr = err
				return
			}
			if ready == 0 {
				continue
			}
			n, err = unix.Read(int(fd), body)
			if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) {
				continue
			}
			resultErr = err
			if n == 0 && err == nil {
				resultErr = io.EOF
			}
			return
		}
	})
	if controlErr != nil {
		resultErr = errors.Join(resultErr, controlErr)
	}
	return n, resultErr
}

func (o *configurationTerminalFile) WritePublic(ctx context.Context, body []byte) error {
	o.writeMu.Lock()
	defer o.writeMu.Unlock()
	_, err := o.operation()
	if err != nil {
		return err
	}
	defer o.active.Done()
	o.mu.Lock()
	fd, terminal := o.writeFD, o.modes != nil
	o.mu.Unlock()
	if !terminal || fd < 0 || ctx == nil {
		return errConfigurationInputFile
	}
	deadline, finite := ctx.Deadline()
	if !finite {
		return errConfigurationInputFile
	}
	for len(body) > 0 {
		o.mu.Lock()
		closed := o.closed
		o.mu.Unlock()
		if closed || ctx.Err() != nil {
			return errors.Join(errConfigurationInputFile, ctx.Err())
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return context.DeadlineExceeded
		}
		n, err := unix.Write(fd, body)
		if n > 0 {
			body = body[n:]
		}
		if err == nil {
			continue
		}
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if !errors.Is(err, unix.EAGAIN) {
			return err
		}
		wait := min(remaining, 50*time.Millisecond)
		_, err = unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}, int((wait+time.Millisecond-1)/time.Millisecond))
		if err != nil && !errors.Is(err, unix.EINTR) {
			return err
		}
	}
	return nil
}

func (o *configurationTerminalFile) FlushInput() error {
	file, err := o.operation()
	if err != nil {
		return err
	}
	defer o.active.Done()
	var flushErr error
	raw, err := file.SyscallConn()
	if err != nil {
		return err
	}
	err = raw.Control(func(fd uintptr) { flushErr = configurationInputFlush(int(fd)) })
	return errors.Join(err, flushErr)
}

func (o *configurationInputFile) Close() error {
	o.closeOnce.Do(func() {
		if o.ownedOriginal != nil {
			defer func() { o.closeErr = errors.Join(o.closeErr, o.ownedOriginal.Close()) }()
		}
		o.mu.Lock()
		o.closed = true
		file, modes, restore, writeFD := o.file, o.modes, o.restore, o.writeFD
		o.mu.Unlock()
		if file == nil {
			return
		}
		closeErr := file.Close()
		o.active.Wait()
		var cleanupErr error
		runtime.LockOSThread()
		restoreSignals, maskErr := configurationInputBlockOutputSignal()
		cleanupErr = errors.Join(cleanupErr, maskErr)
		controlErr := o.original.Control(func(fd uintptr) {
			if modes != nil && maskErr == nil {
				// The shared descriptor is still nonblocking. Cleanup cannot wait
				// on a full terminal output queue after the input owner joined.
				const disablePaste = "\x1b[?2004l"
				n, err := unix.Write(writeFD, []byte(disablePaste))
				if n != len(disablePaste) {
					err = errors.Join(err, io.ErrShortWrite)
				}
				cleanupErr = errors.Join(cleanupErr, err, configurationInputFlush(int(fd)), configurationInputSetTerminalState(int(fd), modes))
			}
			if restore {
				_, err := unix.FcntlInt(fd, unix.F_SETFL, o.flags)
				cleanupErr = errors.Join(cleanupErr, err)
			}
		})
		if restoreSignals != nil {
			cleanupErr = errors.Join(cleanupErr, restoreSignals())
		}
		runtime.UnlockOSThread()
		if writeFD >= 0 {
			cleanupErr = errors.Join(cleanupErr, unix.Close(writeFD))
		}
		o.closeErr = errors.Join(closeErr, controlErr, cleanupErr)
	})
	return o.closeErr
}
