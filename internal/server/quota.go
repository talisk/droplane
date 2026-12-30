package server

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
)

// quotaReservation tracks reserved bytes and tracked temporary/staging entries for a single in-flight upload
// and releases them on completion or error.
type quotaReservation struct {
	srv      *Server
	reserved int64
	tracked  map[string]struct{}
	released bool
}

var (
	errQuotaExceeded    = errors.New("storage quota exceeded")
	errQuotaUnavailable = errors.New("storage quota stats unavailable")
)

func strictDirSize(root string) (int64, error) {
	var total int64
	err := filepath.Walk(root, func(_ string, info os.FileInfo, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if info != nil && !info.IsDir() {
			if info.Size() > math.MaxInt64-total {
				return errQuotaUnavailable
			}
			total += info.Size()
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return total, nil
}

// refreshQuotaLocked reconciles the disk and SQLite once on admission. The
// data directory is locked to this process. Between admissions our only writers
// are reservations, which charge bytes before writing. Releasing one invalidates
// the shared snapshot: its files may now be committed or left behind on failure.
// GC and revocation only reduce usage, so a stale high estimate is safe and is
// refreshed on the single GC retry before refusing a request.
func (s *Server) refreshQuotaLocked(ctx context.Context) error {
	s.quotaBaselineValid = false
	st, err := s.store.Stats(ctx, s.now())
	if err != nil {
		return fmt.Errorf("%w: %v", errQuotaUnavailable, err)
	}
	disk, err := s.quotaSizeFn(filepath.Join(s.cfg.DataDir, "artifacts"))
	if err != nil {
		return fmt.Errorf("%w: inspect artifacts: %v", errQuotaUnavailable, err)
	}
	used := max(st.TotalBytes, disk)
	credited := make(map[*quotaReservation]int64)
	for _, sub := range []string{"tmp", "staging"} {
		root := filepath.Join(s.cfg.DataDir, sub)
		entries, err := os.ReadDir(root)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("%w: inspect %s: %v", errQuotaUnavailable, sub, err)
		}
		for _, entry := range entries {
			size, err := s.quotaSizeFn(filepath.Join(root, entry.Name()))
			if err != nil {
				return fmt.Errorf("%w: inspect %s: %v", errQuotaUnavailable, sub, err)
			}
			// A tracked file is covered only up to its owner's reservation.
			// Charge any excess (e.g. a signing workspace that grew too far)
			// without spending another request's unwritten reservation.
			if owner := s.activeTempEntries[sub+"/"+entry.Name()]; owner != nil {
				covered := min(size, owner.reserved-credited[owner])
				credited[owner] += covered
				size -= covered
			}
			if size > math.MaxInt64-used {
				return errQuotaUnavailable
			}
			used += size
		}
	}
	s.quotaBaseline = used
	s.quotaBaselineValid = true
	return nil
}

// freeHeadroomLocked pessimistically treats every reservation as unwritten.
// Only near the volume floor do we need to measure bytes already on disk.
// Inspect just the active workspaces and cap credits per owner: orphan bytes
// and other uploads' excess must never cancel an unwritten reservation.
func (s *Server) freeHeadroomLocked(preferredDelta int64) (int64, error) {
	free, err := s.freeDiskBytes(s.cfg.DataDir)
	if err != nil {
		return 0, fmt.Errorf("%w: inspect free disk space: %v", errQuotaUnavailable, err)
	}
	headroom := max(0, free-s.cfg.MinFreeDiskBytes)
	if headroom == 0 || headroom-s.reservedBytes >= preferredDelta || len(s.activeTempEntries) == 0 {
		return headroom - s.reservedBytes, nil
	}
	written := make(map[*quotaReservation]int64)
	for rel, owner := range s.activeTempEntries {
		size, err := s.quotaSizeFn(filepath.Join(s.cfg.DataDir, rel))
		if err != nil {
			return 0, fmt.Errorf("%w: inspect active upload: %v", errQuotaUnavailable, err)
		}
		written[owner] += min(size, owner.reserved-written[owner])
	}
	unwritten := s.reservedBytes
	for _, n := range written {
		unwritten -= n
	}
	// Writes can continue during inspection. Sample free space after counting
	// existing files, never crediting a write absent from the free-space sample.
	free, err = s.freeDiskBytes(s.cfg.DataDir)
	if err != nil {
		return 0, fmt.Errorf("%w: inspect free disk space: %v", errQuotaUnavailable, err)
	}
	return max(0, free-s.cfg.MinFreeDiskBytes) - unwritten, nil
}

// TrackTemp registers a top-level entry under DataDir/tmp or DataDir/staging (e.g. "tmp/upload-123" or "staging/<tok>")
// as owned by this active reservation.
func (q *quotaReservation) TrackTemp(rel string) {
	if q == nil || q.srv == nil || rel == "" {
		return
	}
	q.srv.quotaMu.Lock()
	if !q.released {
		if q.tracked == nil {
			q.tracked = make(map[string]struct{})
		}
		q.tracked[rel] = struct{}{}
		q.srv.activeTempEntries[rel] = q
	}
	q.srv.quotaMu.Unlock()
}

// UntrackTemp removes a previously tracked entry after it has been deleted or moved out of tmp/staging.
func (q *quotaReservation) UntrackTemp(rel string) {
	if q == nil || q.srv == nil || rel == "" {
		return
	}
	q.srv.quotaMu.Lock()
	defer q.srv.quotaMu.Unlock()
	if q.srv.activeTempEntries[rel] != q {
		return
	}
	// An unsuccessful cleanup turns a tracked workspace into an orphan.
	if _, err := os.Lstat(filepath.Join(q.srv.cfg.DataDir, rel)); !os.IsNotExist(err) {
		q.srv.quotaBaselineValid = false
	}
	delete(q.tracked, rel)
	delete(q.srv.activeTempEntries, rel)
}

// quotaStreamWriter reserves space before writes, including extraction
// callbacks. ReserveUpTo avoids triggering GC just because rounding a chunk
// would exceed the remaining quota.
type quotaStreamWriter struct {
	ctx     context.Context
	qRes    *quotaReservation
	written int64
}

func (w *quotaStreamWriter) Write(p []byte) (int, error) {
	if err := w.reserve(int64(len(p))); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (w *quotaStreamWriter) reserve(delta int64) error {
	if delta < 0 || delta > math.MaxInt64-w.written {
		return errQuotaExceeded
	}
	next := w.written + delta
	if w.qRes != nil && next > w.qRes.reserved {
		const step = 256 << 10
		preferred := next
		if next <= math.MaxInt64-step {
			preferred = (next + step - 1) / step * step
		}
		if _, err := w.qRes.ReserveUpTo(w.ctx, preferred, next); err != nil {
			return err
		}
	}
	w.written = next
	return nil
}

func (q *quotaReservation) Adjust(ctx context.Context, total int64) error {
	_, err := q.ReserveUpTo(ctx, total, total)
	return err
}

// ReserveUpTo grants at least minRequiredTotal, up to preferredTotal, so
// external signers can be capped to their exact pre-reserved disk budget.
func (q *quotaReservation) ReserveUpTo(ctx context.Context, preferredTotal, minRequiredTotal int64) (int64, error) {
	return q.reserve(ctx, preferredTotal, minRequiredTotal, false)
}

func (q *quotaReservation) reserve(ctx context.Context, preferred, required int64, admission bool) (int64, error) {
	required = max(0, required)
	preferred = max(preferred, required)
	if q == nil || q.srv == nil || (q.srv.cfg.MaxStorageBytes <= 0 && q.srv.cfg.MinFreeDiskBytes <= 0) {
		return preferred, nil
	}
	s := q.srv
	try := func(refresh bool) (int64, error) {
		s.quotaMu.Lock()
		defer s.quotaMu.Unlock()
		if q.released {
			return 0, errors.New("quota reservation already released")
		}
		delta := preferred - q.reserved
		if s.cfg.MaxStorageBytes > 0 && (refresh || (delta > 0 && !s.quotaBaselineValid)) {
			if err := s.refreshQuotaLocked(ctx); err != nil {
				return 0, err
			}
		}
		if delta > 0 {
			room := math.MaxInt64 - s.reservedBytes
			if s.cfg.MaxStorageBytes > 0 {
				room = min(room, max(0, s.cfg.MaxStorageBytes-s.quotaBaseline)-s.reservedBytes)
			}
			if s.cfg.MinFreeDiskBytes > 0 && room > 0 {
				diskRoom, err := s.freeHeadroomLocked(min(delta, room))
				if err != nil {
					return 0, err
				}
				room = min(room, diskRoom)
			}
			delta = min(delta, max(0, room))
			if delta < required-q.reserved {
				return 0, errQuotaExceeded
			}
		}
		s.reservedBytes += delta
		q.reserved += delta
		return q.reserved, nil
	}
	granted, err := try(admission)
	if !errors.Is(err, errQuotaExceeded) {
		return granted, err
	}
	// GC itself consults the in-flight registry. Never hold quotaMu here.
	_, _, _ = s.RunGC(ctx)
	return try(true)
}

// promote transfers accounting from the reservation to the artifact tree.
// No upload writes follow this same-filesystem rename. A concurrent admission
// observes either the held reservation or the published files, never both.
// The separate in-flight marker protects the directory until SQLite commits.
func (q *quotaReservation) promote(stageDir, artDir string) error {
	q.srv.quotaMu.Lock()
	defer q.srv.quotaMu.Unlock()
	if q.released {
		return errors.New("quota reservation already released")
	}
	if err := os.Rename(stageDir, artDir); err != nil {
		return err
	}
	q.releaseLocked()
	return nil
}

func (q *quotaReservation) Release() {
	if q == nil || q.srv == nil {
		return
	}
	q.srv.quotaMu.Lock()
	q.releaseLocked()
	q.srv.quotaMu.Unlock()
}

func (q *quotaReservation) releaseLocked() {
	if q.released {
		return
	}
	q.srv.quotaBaselineValid = false
	q.srv.reservedBytes -= q.reserved
	for rel := range q.tracked {
		delete(q.srv.activeTempEntries, rel)
	}
	q.tracked = nil
	q.reserved = 0
	q.released = true
}
