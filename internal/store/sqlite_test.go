package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/talisk/droplane/internal/model"
)

func TestStoreLifecycle(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer st.Close()

	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	future := now.Add(24 * time.Hour)
	past := now.Add(-1 * time.Hour)

	r1 := &model.Release{
		Token:     "aaaaaaaaaaaaaaaaaaaaaaaaaa",
		AppSlug:   "demo",
		AppName:   "Demo",
		Kind:      model.KindWeb,
		FileSize:  1024,
		CreatedAt: now,
		ExpiresAt: &future,
	}
	r2 := &model.Release{
		Token:     "bbbbbbbbbbbbbbbbbbbbbbbbbb",
		AppSlug:   "demo",
		AppName:   "Demo",
		Kind:      model.KindWeb,
		FileSize:  2048,
		CreatedAt: now.Add(-10 * time.Minute),
		ExpiresAt: &past,
	}

	if err := st.Create(ctx, r1); err != nil {
		t.Fatal(err)
	}
	if err := st.Create(ctx, r2); err != nil {
		t.Fatal(err)
	}

	got, err := st.Get(ctx, r1.Token)
	if err != nil || got.AppSlug != "demo" {
		t.Fatalf("Get failed: got=%+v err=%v", got, err)
	}

	active, err := st.List(ctx, ListFilter{AppSlug: "demo"})
	if err != nil || len(active) != 1 || active[0].Token != r1.Token {
		t.Fatalf("expected 1 active release, got %d (err=%v)", len(active), err)
	}

	all, err := st.List(ctx, ListFilter{AppSlug: "demo", IncludeClosed: true})
	if err != nil || len(all) != 2 {
		t.Fatalf("expected 2 total releases, got %d", len(all))
	}

	if err := st.IncrementDownload(ctx, r1.Token); err != nil {
		t.Fatal(err)
	}
	stats, err := st.Stats(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	if stats.ActiveReleases != 1 || stats.TotalBytes != 1024 || stats.TotalDownloads != 1 {
		t.Fatalf("unexpected stats: %+v", stats)
	}

	candidates, err := st.ListPurgeCandidates(ctx, now)
	if err != nil || len(candidates) != 1 || candidates[0] != r2.Token {
		t.Fatalf("unexpected purge candidates: %v (err=%v)", candidates, err)
	}

	if err := st.Revoke(ctx, r1.Token, now); err != nil {
		t.Fatal(err)
	}
	afterRevoke, _ := st.Get(ctx, r1.Token)
	if afterRevoke.IsActive(now) {
		t.Fatal("expected revoked release to be inactive")
	}
}
