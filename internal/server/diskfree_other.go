//go:build !unix

package server

import "math"

func volumeFreeBytes(_ string) (int64, error) {
	return math.MaxInt64, nil
}
