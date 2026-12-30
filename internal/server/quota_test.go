package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/talisk/droplane/internal/model"
)

// reserveQuota models an upload whose exact disk requirement is known at admission.
func (s *Server) reserveQuota(ctx context.Context, bytesNeeded int64) (*quotaReservation, error) {
	q := &quotaReservation{srv: s}
	bytesNeeded = max(0, bytesNeeded)
	if _, err := q.reserve(ctx, bytesNeeded, bytesNeeded, true); err != nil {
		return nil, err
	}
	return q, nil
}

func mustReserve(t *testing.T, s *Server, n int64) *quotaReservation {
	t.Helper()
	q, err := s.reserveQuota(t.Context(), n)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(q.Release)
	return q
}

func TestQuotaAccountsForOrphansDuringConcurrentUpload(t *testing.T) {
	for _, scenario := range []string{"release", "untrack", "overshoot"} {
		t.Run(scenario, func(t *testing.T) {
			s, now := newTestServer(t, func(c *Config) { c.MaxStorageBytes = 100 })
			a := mustReserve(t, s, 10)
			b := mustReserve(t, s, 30)
			const rel = "tmp/pending"
			b.TrackTemp(rel)
			path := filepath.Join(s.cfg.DataDir, rel)
			if err := os.WriteFile(path, make([]byte, 40), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(path, *now, *now); err != nil {
				t.Fatal(err)
			}
			switch scenario {
			case "release":
				// The second request returned with a leaked workspace.
				b.Release()
			case "untrack":
				// A failed cleanup converts the workspace to an orphan.
				b.UntrackTemp(rel)
				if err := b.Adjust(t.Context(), 0); err != nil {
					t.Fatal(err)
				}
			case "overshoot":
				// A signing tool exceeded its own reservation. The extra
				// bytes cannot cancel another upload's unwritten budget.
				if _, err := s.reserveQuota(t.Context(), 51); !errors.Is(err, errQuotaExceeded) {
					t.Fatalf("overcommitted shared workspace: %v", err)
				}
			}
			if err := a.Adjust(t.Context(), 60); err != nil {
				t.Fatalf("exact fit: %v", err)
			}
			if err := a.Adjust(t.Context(), 61); !errors.Is(err, errQuotaExceeded) {
				t.Fatalf("grew past quota: %v", err)
			}
			if a.reserved != 60 {
				t.Fatalf("failed adjustment changed reservation: %d", a.reserved)
			}
		})
	}
}

func TestQuotaHeadroomAndPartialGrants(t *testing.T) {
	s, _ := newTestServer(t, func(c *Config) {
		c.MinFreeDiskBytes = 100
		c.MaxStorageBytes = 0
	})
	free := int64(200)
	s.freeDiskBytesFn = func(string) (int64, error) { return free, nil }
	a := mustReserve(t, s, 40)
	b := mustReserve(t, s, 30)
	a.TrackTemp("tmp/input")
	if err := os.WriteFile(filepath.Join(s.cfg.DataDir, "tmp", "input"), make([]byte, 60), 0o600); err != nil {
		t.Fatal(err)
	}
	free -= 60
	// Only 40 bytes are free above the floor. A has fully written its
	// reservation, B has 30 unwritten bytes, and the excess belongs to A.
	granted, err := b.ReserveUpTo(t.Context(), 100, 40)
	if err != nil || granted != 40 {
		t.Fatalf("grant = %d, %v, want 40", granted, err)
	}
	if err := b.Adjust(t.Context(), 41); !errors.Is(err, errQuotaExceeded) {
		t.Fatalf("ignored headroom: %v", err)
	}
	s.freeDiskBytesFn = func(string) (int64, error) { return 0, os.ErrPermission }
	for _, n := range []int64{40, 20} {
		if err := b.Adjust(t.Context(), n); err != nil {
			t.Fatalf("unneeded disk lookup: %v", err)
		}
	}
	if err := b.Adjust(t.Context(), 21); !errors.Is(err, errQuotaUnavailable) {
		t.Fatalf("disk lookup failure: %v", err)
	}
	b.Release()
	b.Release()
	if err := b.Adjust(t.Context(), 0); err == nil {
		t.Fatal("released reservation reused")
	}
}

func TestQuotaGCAndStreamBoundaries(t *testing.T) {
	s, _ := newTestServer(t, func(c *Config) { c.MaxStorageBytes = 100 })
	dir := s.artifactDir("orphan")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "data")
	if err := os.WriteFile(path, make([]byte, 40), 0o600); err != nil {
		t.Fatal(err)
	}
	q := mustReserve(t, s, 0)
	stream := &quotaStreamWriter{ctx: t.Context(), qRes: q}
	if err := stream.reserve(60); err != nil {
		t.Fatal(err)
	}
	if q.reserved != 60 {
		t.Fatalf("rounding should grant up to the limit, got %d", q.reserved)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("unnecessary GC: %v", err)
	}
	// Only the actual next byte needs the orphan reclaimed.
	if err := stream.reserve(1); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("orphan not reclaimed: %v", err)
	}
	if err := stream.reserve(39); err != nil {
		t.Fatal(err)
	}
	for _, n := range []int64{1, math.MaxInt64} {
		if err := stream.reserve(n); !errors.Is(err, errQuotaExceeded) {
			t.Fatalf("reserved %d beyond quota: %v", n, err)
		}
	}
	if _, err := s.reserveQuota(t.Context(), math.MaxInt64); !errors.Is(err, errQuotaExceeded) {
		t.Fatalf("overflowed quota: %v", err)
	}
}

func TestStorageDisplayCacheNeverGrantsQuota(t *testing.T) {
	s, now := newTestServer(t, nil)
	data := bytes.Repeat([]byte("a"), 128)
	zipData := makeZipBytes(t, map[string][]byte{"index.html": data})
	rec := multipartUpload(t, s, s.cfg.AdminToken, map[string]string{"app": "quota", "kind": "web", "silent": "true"}, "site.zip", zipData)
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload: %d %s", rec.Code, rec.Body.String())
	}
	var r model.ReleaseResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	if report := s.InspectStorage(t.Context()); report.ArtifactDiskBytes != 128 || report.ReclaimableDirs != 0 {
		t.Fatalf("initial report: %+v", report)
	}
	if err := os.WriteFile(filepath.Join(s.artifactDir(r.Token), "extra"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.reserveQuota(t.Context(), s.cfg.MaxStorageBytes-128); !errors.Is(err, errQuotaExceeded) {
		t.Fatalf("admission used stale display size: %v", err)
	}
	*now = now.Add(31 * time.Second)
	if report := s.InspectStorage(t.Context()); report.ArtifactDiskBytes != 129 {
		t.Fatalf("stale report: %+v", report)
	}
	if out := s.revokeRelease(t.Context(), r.Token, *now); !out.FullyCleaned() {
		t.Fatalf("revoke: %+v", out)
	}
	if report := s.InspectStorage(t.Context()); report.ArtifactDiskBytes != 0 || report.ArtifactDirCount != 0 {
		t.Fatalf("revoked artifact still counted: %+v", report)
	}
}

// Count work instead of timing it: the regression must fail on both a tiny
// CI fixture and a host with a large artifact tree.
func TestQuotaScanCountIndependentOfChunkCount(t *testing.T) {
	s, _ := newTestServer(t, func(c *Config) { c.MinFreeDiskBytes = 256 << 20 })
	scans := 0
	s.quotaSizeFn = func(path string) (int64, error) {
		scans++
		return strictDirSize(path)
	}
	s.freeDiskBytesFn = func(string) (int64, error) { return 2 << 30, nil }
	q := mustReserve(t, s, 0)
	q.TrackTemp("tmp/mock-upload")
	w := &quotaStreamWriter{ctx: t.Context(), qRes: q}
	for range 256 {
		if err := w.reserve(32 << 10); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 256 {
		if err := q.Adjust(t.Context(), w.written+int64(i+1)*(32<<10)); err != nil {
			t.Fatal(err)
		}
	}
	if scans != 1 {
		t.Fatalf("single upload triggered %d disk scans", scans)
	}
	s.quotaSizeFn = func(string) (int64, error) { return 0, os.ErrPermission }
	if _, err := s.reserveQuota(t.Context(), 1); !errors.Is(err, errQuotaUnavailable) {
		t.Fatalf("fresh admission did not fail closed: %v", err)
	}
	if err := q.Adjust(t.Context(), 17<<20); !errors.Is(err, errQuotaUnavailable) {
		t.Fatalf("continued after failed reconciliation: %v", err)
	}
}

func TestQuotaPromotionTransfersReservationBeforeDatabaseCommit(t *testing.T) {
	s, _ := newTestServer(t, nil)
	data := bytes.Repeat([]byte("x"), 1024)
	var checked bool
	s.beforeCommitHook = func() {
		checked = true
		// The final directory is visible but the release row is not. A new
		// request must see those bytes exactly once during this interval.
		remaining := s.cfg.MaxStorageBytes - int64(len(data))
		q := mustReserve(t, s, remaining)
		defer q.Release()
		if err := q.Adjust(t.Context(), remaining+1); !errors.Is(err, errQuotaExceeded) {
			t.Fatalf("promoted bytes unaccounted: %v", err)
		}
	}
	rec := multipartUpload(t, s, s.cfg.AdminToken, map[string]string{"app": "promotion", "kind": "web", "silent": "true"}, "site.zip", makeZipBytes(t, map[string][]byte{"index.html": data}))
	if !checked || rec.Code != http.StatusCreated {
		t.Fatalf("upload: %d %s", rec.Code, rec.Body.String())
	}
}

func TestQuotaPromotionFailureAndResidualInput(t *testing.T) {
	s, now := newTestServer(t, func(c *Config) { c.MaxStorageBytes = 100 })
	const token = "publishing"
	s.markInflight(token)
	defer s.unmarkInflight(token)
	other := mustReserve(t, s, 10)
	q := mustReserve(t, s, 30)
	stage := s.stagingDir(token)
	art := s.artifactDir(token)
	q.TrackTemp("staging/" + token)
	q.TrackTemp("tmp/input")
	if err := q.promote(stage, art); err == nil || q.released || s.reservedBytes != 40 {
		t.Fatalf("failed rename dropped reservation: %v, reserved=%d", err, s.reservedBytes)
	}
	if err := os.Mkdir(stage, 0o700); err != nil {
		t.Fatal(err)
	}
	for path, n := range map[string]int{filepath.Join(stage, "file"): 20, filepath.Join(s.cfg.DataDir, "tmp", "input"): 10} {
		if err := os.WriteFile(path, make([]byte, n), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, *now, *now); err != nil {
			t.Fatal(err)
		}
	}
	if err := q.promote(stage, art); err != nil {
		t.Fatal(err)
	}
	if err := other.Adjust(t.Context(), 70); err != nil {
		t.Fatalf("exact fit: %v", err)
	}
	if err := other.Adjust(t.Context(), 71); !errors.Is(err, errQuotaExceeded) {
		t.Fatalf("residual input no longer charged: %v", err)
	}
}

func TestQuotaWorkspaceCleanupMustFinishBeforeReusingBudget(t *testing.T) {
	s, now := newTestServer(t, func(c *Config) { c.MaxStorageBytes = 100 })
	q := mustReserve(t, s, 100)
	stage := uploadStage{quota: q}
	const rel = "tmp/signing"
	path := filepath.Join(s.cfg.DataDir, rel)
	q.TrackTemp(rel)
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "pending"), make([]byte, 100), 0o600); err != nil {
		t.Fatal(err)
	}
	stale := now.Add(-2 * time.Hour)
	if err := os.Chtimes(path, stale, stale); err != nil {
		t.Fatal(err)
	}
	if err := stage.discardTemp(path, func(string) error { return os.ErrPermission }); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("unexpected cleanup result: %v", err)
	}
	if _, err := s.reserveQuota(t.Context(), 1); !errors.Is(err, errQuotaExceeded) {
		t.Fatalf("reused failed workspace: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("workspace lost GC protection: %v", err)
	}
	if err := stage.discardTemp(path, os.RemoveAll); err != nil {
		t.Fatal(err)
	}
	if err := q.Adjust(t.Context(), 0); err != nil {
		t.Fatal(err)
	}
	mustReserve(t, s, 100)
}

func TestQuotaChargesStoredBytesWithoutMultipartFraming(t *testing.T) {
	t.Parallel()
	page := []byte("small page")
	body := makeZipBytes(t, map[string][]byte{"index.html": page})
	for _, tc := range []struct {
		name  string
		limit int
		want  int
	}{
		{"exact peak", len(body) + len(page), http.StatusCreated},
		{"below peak", len(body) + len(page) - 1, http.StatusInsufficientStorage},
		{"below file", len(body) - 1, http.StatusInsufficientStorage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := newTestServer(t, func(c *Config) { c.MaxStorageBytes = int64(tc.limit) })
			rec := multipartUpload(t, s, testAdminToken, map[string]string{
				"app": "site", "kind": "web", "silent": "true", "notes": strings.Repeat("a", 1024),
			}, "site.zip", body)
			if rec.Code != tc.want {
				t.Fatalf("got %d, want %d: %s", rec.Code, tc.want, rec.Body.String())
			}
		})
	}
}
