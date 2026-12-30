package store

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/talisk/droplane/internal/model"
)

func TestExistingReleaseTokensAcrossBatches(t *testing.T) {
	t.Parallel()
	st := openTestStore(t, filepath.Join(t.TempDir(), "cleanup.db"))
	ctx, now := t.Context(), time.Unix(50, 0)
	tokens := make([]string, 1100)
	for i := range tokens {
		tokens[i] = fmt.Sprintf("entry-%d", i)
	}
	for _, r := range []*model.Release{
		{Token: tokens[0], CreatedAt: now},
		{Token: tokens[500], CreatedAt: now, ExpiresAt: &now},
		{Token: tokens[1099], CreatedAt: now, RevokedAt: &now},
	} {
		if err := st.Create(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	found, err := st.ExistingReleaseTokens(ctx, append(tokens, tokens[0], "entry-%", "a'b"))
	if err != nil || len(found) != 3 {
		t.Fatalf("batch lookup: %v, %v", found, err)
	}
	for _, i := range []int{0, 500, 1099} {
		if _, ok := found[tokens[i]]; !ok {
			t.Fatalf("missing %q", tokens[i])
		}
	}
	empty, err := st.ExistingReleaseTokens(ctx, nil)
	if err != nil || len(empty) != 0 {
		t.Fatalf("empty batch: %v, %v", empty, err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if partial, err := st.ExistingReleaseTokens(cancelled, tokens); !errors.Is(err, context.Canceled) || partial != nil {
		t.Fatalf("cancelled lookup: %v, %v", partial, err)
	}
}

func TestCleanupRetainsPendingFilesAndRollsBackFailure(t *testing.T) {
	t.Parallel()
	st := openTestStore(t, filepath.Join(t.TempDir(), "cleanup.db"))
	ctx, now := t.Context(), time.Unix(50, 0)
	r := &model.Release{Token: "pending", FileSize: 42, CreatedAt: now, ExpiresAt: &now}
	if err := st.Create(ctx, r); err != nil {
		t.Fatal(err)
	}
	if n, _, err := st.PurgeClosedCleaned(ctx, now); err != nil || n != 0 {
		t.Fatalf("purge with pending files: %d, %v", n, err)
	}
	if err := st.ClearReleaseFileSize(ctx, r.Token); err != nil {
		t.Fatal(err)
	}
	g := &model.ReleaseGroup{Token: "group", ReleaseTokens: []string{r.Token}, CreatedAt: now, ExpiresAt: &now}
	if err := st.CreateGroup(ctx, g); err != nil {
		t.Fatal(err)
	}
	if active, err := st.ListGroups(ctx, "", false, 10); err != nil || len(active) != 0 {
		t.Fatalf("active groups: %v, %v", active, err)
	}
	if all, err := st.ListGroups(ctx, "", true, 10); err != nil || len(all) != 1 || all[0].Token != g.Token {
		t.Fatalf("all groups: %v, %v", all, err)
	}
	execSQL(t, st.db, `CREATE TRIGGER stop_cleanup BEFORE DELETE ON release_groups BEGIN SELECT RAISE(ABORT, 'cleanup failed'); END`)
	if n, m, err := st.PurgeClosedCleaned(ctx, now); err == nil || n != 0 || m != 0 {
		t.Fatalf("expected cleanup failure: %d %d, %v", n, m, err)
	}
	if _, err := st.Get(ctx, r.Token); err != nil {
		t.Fatalf("release was not restored after group cleanup failed: %v", err)
	}
	execSQL(t, st.db, "DROP TRIGGER stop_cleanup")
	if n, m, err := st.PurgeClosedCleaned(ctx, now); err != nil || n != 1 || m != 1 {
		t.Fatalf("retry: %d %d, %v", n, m, err)
	}
}

func TestAdminRecoveryAndSessionRollback(t *testing.T) {
	t.Parallel()
	st := openTestStore(t, filepath.Join(t.TempDir(), "sessions.db"))
	ctx, now := t.Context(), time.Unix(50, 0)
	if err := st.UpsertAdminAccount(ctx, "admin", "original", now); err != nil {
		t.Fatal(err)
	}
	session := &AdminSession{TokenHash: "existing", AuthMethod: "password", CredentialVersion: 1, CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour)}
	if err := st.CreateAdminSession(ctx, session); err != nil {
		t.Fatal(err)
	}
	codes := []string{"first", "second"}
	if _, err := st.EnableAdminTOTPAtomic(ctx, "admin", 1, "sealed", 1, codes, session.TokenHash, now); err != nil {
		t.Fatal(err)
	}
	ch := &Admin2FAChallenge{ChallengeID: "challenge", Username: "admin", CredentialVersion: 2, ExpiresAt: session.ExpiresAt}
	if err := st.CreateAdmin2FAChallenge(ctx, ch); err != nil {
		t.Fatal(err)
	}
	verify := func(acc *AdminAccount) (string, int64, []string, bool) {
		return "password+recovery", 0, codes[1:], slices.Equal(acc.RecoveryHashes, codes)
	}
	consume := func(hash string) error {
		next := *session
		next.TokenHash = hash
		_, err := st.ConsumeAdmin2FAAndCreateSession(ctx, ch.ChallengeID, "admin", 2, 5, now, verify, &next)
		return err
	}
	// A duplicate session hash fails after the challenge and code have been consumed.
	if err := consume(session.TokenHash); err == nil {
		t.Fatal("unexpectedly replaced an existing session")
	}
	active, err := st.GetActiveAdmin2FAChallenge(ctx, ch.ChallengeID, now)
	if err != nil || active.FailedAttempts != 0 {
		t.Fatalf("challenge not restored: %+v, %v", active, err)
	}
	if err := consume("new"); err != nil {
		t.Fatalf("retry failed after duplicate: %v", err)
	}
	if err := consume("again"); !errors.Is(err, ErrChallengeInvalid) {
		t.Fatalf("challenge reuse: %v", err)
	}
	acc, err := st.GetAdminAccount(ctx)
	if err != nil || !slices.Equal(acc.RecoveryHashes, codes[1:]) {
		t.Fatalf("recovery state: %+v, %v", acc, err)
	}
	if err := st.DeleteAdminSession(ctx, "new"); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteAdminSession(ctx, "new"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleting a missing session: %v", err)
	}
	if _, err := st.UpsertAdminAccountAndRevokeSessions(ctx, "admin", "changed", "new", now); !errors.Is(err, ErrConflict) {
		t.Fatalf("revoked caller: %v", err)
	}
	acc, err = st.GetAdminAccount(ctx)
	if err != nil || acc.PasswordHash != "original" || acc.CredentialVersion != 2 {
		t.Fatalf("credential rollback: %+v, %v", acc, err)
	}
	if _, err := st.GetAdminSession(ctx, session.TokenHash, now); err != nil {
		t.Fatalf("other session lost on rollback: %v", err)
	}

	execSQL(t, st.db, `CREATE TRIGGER stop_cleanup BEFORE DELETE ON admin_2fa_challenges BEGIN SELECT RAISE(ABORT, 'cleanup failed'); END`)
	if _, err := st.PurgeExpiredAdminSessions(ctx, session.ExpiresAt); err == nil {
		t.Fatal("failed 2FA cleanup was not reported")
	}
	checkInt(t, st.db, "SELECT count(*) FROM admin_sessions", 1)
	execSQL(t, st.db, "DROP TRIGGER stop_cleanup")
	if n, err := st.PurgeExpiredAdminSessions(ctx, session.ExpiresAt); err != nil || n != 1 {
		t.Fatalf("retrying session cleanup: %d, %v", n, err)
	}
	checkInt(t, st.db, "SELECT count(*) FROM admin_2fa_challenges", 0)
}

// A held writer used to stall every preview request. A read must see the
// last committed state and observe the revocation on its next lookup.
func TestPublicLookupsDuringWrite(t *testing.T) {
	t.Parallel()
	st := openTestStore(t, filepath.Join(t.TempDir(), "builds #1 + 100%?", "catalog.db"))
	ctx, now := t.Context(), time.Unix(500, 0)
	r := &model.Release{Token: "artifact", CreatedAt: now}
	g := &model.ReleaseGroup{Token: "collection", ReleaseTokens: []string{r.Token}, CreatedAt: now}
	if err := st.Create(ctx, r); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateGroup(ctx, g); err != nil {
		t.Fatal(err)
	}
	if _, err := st.readers.ExecContext(ctx, "UPDATE releases SET download_count = 1"); err == nil {
		t.Fatal("read pool permits writes")
	}
	tx, err := st.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "UPDATE releases SET revoked_at = ?", now.Unix()); err != nil {
		t.Fatal(err)
	}
	readCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if got, err := st.Get(readCtx, r.Token); err != nil || got.RevokedAt != nil {
		t.Fatalf("release before commit: %+v, %v", got, err)
	}
	if got, err := st.GetGroup(readCtx, g.Token); err != nil || got.Token != g.Token {
		t.Fatalf("group before commit: %+v, %v", got, err)
	}
	if got, err := st.FindGroupByReleaseToken(readCtx, r.Token, now); err != nil || got.Token != g.Token {
		t.Fatalf("membership before commit: %+v, %v", got, err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if got, err := st.Get(ctx, r.Token); err != nil || got.RevokedAt == nil {
		t.Fatalf("release after commit: %+v, %v", got, err)
	}
}
