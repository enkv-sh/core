//go:build !darwin && !linux

package compositionfull

import (
	"context"
	"errors"
	"io"
	"os"
)

func NewConfigurationInputFile(context.Context, *os.File, bool) (io.ReadCloser, error) {
	return nil, errors.New("configuration input descriptor unavailable")
}
