//go:build !unix

package observability

import (
	"io"
	"os"
)

func openIndependentConfiguration(string, io.Reader) (*os.File, func() error, error) {
	return nil, nil, errConfiguration
}
