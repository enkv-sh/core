//go:build unix

package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

func configurationSetSignalContext(ctx context.Context) (context.Context, context.CancelFunc) {
	// A stop or background-read request cancels confidential collection so its
	// owner restores terminal modes before the command releases the terminal.
	return signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTSTP, syscall.SIGTTIN, syscall.SIGTTOU)
}
