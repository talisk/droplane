//go:build !darwin && !linux

package cli

import (
	"fmt"
	"io"
	"os"
)

func readPasswordFromTTY(_ *os.File, _ io.Writer, _ string) (string, error) {
	return "", fmt.Errorf("interactive no-echo terminal input is unsupported on this OS; pipe password via stdin")
}
