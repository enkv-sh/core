//go:build !unix

package main

import (
	"context"
	"os"
	"os/signal"
)

func configurationSetSignalContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return signal.NotifyContext(ctx, os.Interrupt)
}
