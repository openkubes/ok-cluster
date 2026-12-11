//go:build !unix

package installerrelease

import (
	"errors"
	"os"
)

func checkOwner(string, os.FileInfo) error {
	return errors.New("the installer release cache is supported on macOS and Linux only")
}
