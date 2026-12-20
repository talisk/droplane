//go:build !unix

package server

import (
	"fmt"
	"os"
	"path/filepath"
)

func acquireDataDirLock(dataDir string) (*os.File, error) {
	lockPath := filepath.Join(dataDir, ".droplane.lock")
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		if os.IsExist(err) {
			return nil, fmt.Errorf("data directory %q appears locked by another droplane server instance (%s exists)", dataDir, lockPath)
		}
		return nil, fmt.Errorf("create data dir lock: %w", err)
	}
	_, _ = fmt.Fprintf(f, "%d\n", os.Getpid())
	return f, nil
}

func releaseDataDirLock(f *os.File) {
	if f == nil {
		return
	}
	p := f.Name()
	_ = f.Close()
	if p != "" {
		_ = os.Remove(p)
	}
}
