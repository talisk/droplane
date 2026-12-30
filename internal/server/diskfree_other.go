//go:build !unix

package server

import "math"

func volumeFreeBytes(_ string) (int64, error) {
	return math.MaxInt64, nil
}

func volumeTotalBytes(_ string) (int64, error) {
	return 0, nil
}
