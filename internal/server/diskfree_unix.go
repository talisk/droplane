//go:build unix

package server

import (
	"fmt"
	"math"
	"syscall"
)

func volumeFreeBytes(path string) (int64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, fmt.Errorf("statfs: %w", err)
	}
	bsize := uint64(st.Bsize)
	bavail := uint64(st.Bavail)
	if bsize == 0 || bavail == 0 {
		return 0, nil
	}
	if bavail > uint64(math.MaxInt64)/bsize {
		return math.MaxInt64, nil
	}
	return int64(bavail * bsize), nil
}

func volumeTotalBytes(path string) (int64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, fmt.Errorf("statfs: %w", err)
	}
	bsize := uint64(st.Bsize)
	blocks := uint64(st.Blocks)
	if bsize == 0 || blocks == 0 {
		return 0, nil
	}
	if blocks > uint64(math.MaxInt64)/bsize {
		return math.MaxInt64, nil
	}
	return int64(blocks * bsize), nil
}
