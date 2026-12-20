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

func TestStoreAdminSummarySearchRetentionAndPurge(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "admin.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer st.Close()

	ctx := context.Background()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	future := now.Add(24 * time.Hour)
	past := now.Add(-1 * time.Hour)
	revAt := now.Add(-30 * time.Minute)

	seed := []*model.Release{
		{Token: "a1000000000000000000000001", AppSlug: "alpha", AppName: "Alpha Old", Kind: model.KindWeb, Version: "1.0.0", Notes: "initial", FileSize: 100, CreatedAt: now.Add(-3 * time.Hour), ExpiresAt: &future},
		{Token: "a2000000000000000000000002", AppSlug: "alpha", AppName: "Alpha App", Kind: model.KindWeb, Version: "1.1.0", Notes: "special-search-key", FileSize: 200, CreatedAt: now.Add(-2 * time.Hour), ExpiresAt: &future},
		{Token: "a3000000000000000000000003", AppSlug: "alpha", AppName: "Alpha App", Kind: model.KindWeb, Version: "1.2.0", Notes: "latest", FileSize: 300, CreatedAt: now.Add(-1 * time.Hour), ExpiresAt: &future},
		{Token: "a4000000000000000000000004", AppSlug: "alpha", AppName: "Alpha App", Kind: model.KindAndroid, Version: "1.2.0", BundleID: "com.alpha.app", FileSize: 400, CreatedAt: now.Add(-1 * time.Hour), ExpiresAt: &future},
		{Token: "a5000000000000000000000005", AppSlug: "alpha", AppName: "Alpha App", Kind: model.KindWeb, Version: "0.9.0", FileSize: 500, CreatedAt: now.Add(-5 * time.Hour), ExpiresAt: &past},
		{Token: "b1000000000000000000000001", AppSlug: "beta", AppName: "Beta App", Kind: model.KindIOSAdHoc, Version: "2.0.0", FileSize: 1000, CreatedAt: now.Add(-2 * time.Hour), ExpiresAt: &future},
		{Token: "b2000000000000000000000002", AppSlug: "beta", AppName: "Beta App", Kind: model.KindIOSAdHoc, Version: "2.1.0", FileSize: 1200, CreatedAt: now.Add(-1 * time.Hour), ExpiresAt: &future},
		{Token: "b3000000000000000000000003", AppSlug: "beta", AppName: "Beta App", Kind: model.KindIOSAdHoc, Version: "1.9.0", FileSize: 0, CreatedAt: now.Add(-4 * time.Hour), ExpiresAt: &future, RevokedAt: &revAt},
	}
	for _, r := range seed {
		if err := st.Create(ctx, r); err != nil {
			t.Fatalf("Create %s: %v", r.Token, err)
		}
	}

	if err := st.CreateGroup(ctx, &model.ReleaseGroup{
		Token: "g1000000000000000000000001", AppSlug: "alpha", AppName: "Alpha App", Version: "1.2.0",
		ReleaseTokens: []string{"a3000000000000000000000003", "a4000000000000000000000004"},
		CreatedAt:     now, ExpiresAt: &future,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateGroup(ctx, &model.ReleaseGroup{
		Token: "g2000000000000000000000002", AppSlug: "beta", AppName: "Beta App", Version: "1.9.0",
		ReleaseTokens: []string{"b3000000000000000000000003"},
		CreatedAt:     now.Add(-4 * time.Hour), ExpiresAt: &future, RevokedAt: &revAt,
	}); err != nil {
		t.Fatal(err)
	}

	// App summaries
	apps, err := st.ListAppSummaries(ctx, now)
	if err != nil || len(apps) != 2 {
		t.Fatalf("expected 2 app summaries, got %d (err=%v)", len(apps), err)
	}
	if apps[0].AppSlug != "alpha" || apps[0].ActiveCount != 4 || apps[0].ClosedCount != 1 || apps[0].ActiveBytes != 1000 || len(apps[0].ActiveKinds) != 2 {
		t.Fatalf("unexpected alpha summary: %+v", apps[0])
	}
	if apps[1].AppSlug != "beta" || apps[1].ActiveCount != 2 || apps[1].ClosedCount != 1 || apps[1].ActiveBytes != 2200 {
		t.Fatalf("unexpected beta summary: %+v", apps[1])
	}

	// Keyword search
	matched, err := st.List(ctx, ListFilter{Query: "SPECIAL-SEARCH", Now: now})
	if err != nil || len(matched) != 1 || matched[0].Token != "a2000000000000000000000002" {
		t.Fatalf("keyword search failed: got %d err=%v", len(matched), err)
	}

	// Retention targets (per-app)
	oldAlpha, err := st.ListOldActiveByRetention(ctx, "alpha", 1, now)
	if err != nil || len(oldAlpha) != 2 {
		t.Fatalf("expected 2 old alpha tokens with keep=1, got %v (err=%v)", oldAlpha, err)
	}
	// Retention targets (global)
	oldGlobal, err := st.ListOldActiveByRetention(ctx, "", 1, now)
	if err != nil || len(oldGlobal) != 3 {
		t.Fatalf("expected 3 old global tokens with keep=1, got %v (err=%v)", oldGlobal, err)
	}

	// Active token set
	activeSet, err := st.ListActiveTokenSet(ctx, now)
	if err != nil || len(activeSet) != 6 {
		t.Fatalf("expected 6 active tokens, got %d (err=%v)", len(activeSet), err)
	}

	// Purge closed records (1 expired alpha + 1 revoked beta + 1 revoked group)
	delRel, delGrp, err := st.PurgeClosed(ctx, now)
	if err != nil || delRel != 2 || delGrp != 1 {
		t.Fatalf("unexpected purge counts: rel=%d grp=%d err=%v", delRel, delGrp, err)
	}
	afterStats, err := st.Stats(ctx, now)
	if err != nil || afterStats.TotalReleases != 6 || afterStats.ActiveReleases != 6 || afterStats.ClosedReleases != 0 || afterStats.ActiveGroups != 1 || afterStats.ClosedGroups != 0 {
		t.Fatalf("unexpected stats after purge: %+v (err=%v)", afterStats, err)
	}
}
