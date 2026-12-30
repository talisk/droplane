package server

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/talisk/droplane/internal/auth"
	"github.com/talisk/droplane/internal/store"
)

func TestDisableTokenLoginRevokesOnlyTokenSessions(t *testing.T) {
	s, _ := newTestServer(t, func(c *Config) {
		c.AdminUsername = "tester"
		c.AdminPassword = "test-password-login"
	})
	ctx := t.Context()
	acc, err := s.store.GetAdminAccount(ctx)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(method string) *store.AdminSession {
		t.Helper()
		sess, err := s.issueAdminSession(httptest.NewRecorder(), httptest.NewRequest("POST", "/admin/login", nil),
			"tester", "tester", method, acc.CredentialVersion)
		if err != nil {
			t.Fatal(err)
		}
		return sess
	}
	caller, other, password := issue("token"), issue("token"), issue("password")
	if err := s.store.SetTokenLogin(ctx, caller, false, s.now()); err != nil {
		t.Fatal(err)
	}
	if err := s.store.SetTokenLogin(ctx, other, true, s.now()); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("stale caller could change the policy: %v", err)
	}
	if allowed, _ := s.isTokenLoginAllowed(ctx); allowed {
		t.Fatal("token web login is still enabled")
	}
	if err := s.store.SetTokenLogin(ctx, password, true, s.now()); err != nil {
		t.Fatalf("password session should survive: %v", err)
	}
	for _, sess := range []*store.AdminSession{caller, other} {
		if _, err := s.store.GetAdminSession(ctx, sess.TokenHash, s.now()); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("token session survived disable and re-enable: %v", err)
		}
	}
}

func TestTokenLoginPolicyAcrossRestart(t *testing.T) {
	freshToken := func(t *testing.T) string {
		t.Helper()
		token, err := auth.RandomTokenBase64URL(32)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	for _, change := range []string{"unchanged", "rotated", "disabled"} {
		t.Run(change, func(t *testing.T) {
			cfg := Config{AdminToken: freshToken(t), BaseURL: "https://drop.example.com", DataDir: t.TempDir()}
			open := func() *Server {
				t.Helper()
				s, err := New(cfg)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = s.Close() })
				return s
			}
			s := open()
			login := httptest.NewRequest(http.MethodPost, "/admin/login", strings.NewReader(
				url.Values{"mode": {"token"}, "token": {cfg.AdminToken}}.Encode()))
			login.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rec := httptest.NewRecorder()
			s.ServeHTTP(rec, login)
			cookie := findCookie(rec.Result().Cookies(), cookieAdminSession)
			if cookie == nil {
				t.Fatal("missing token session")
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			switch change {
			case "rotated":
				cfg.AdminToken = freshToken(t)
			case "disabled":
				allow := false
				cfg.AdminAllowTokenLogin = &allow
			}
			s = open()
			req := httptest.NewRequest(http.MethodGet, "/admin", nil)
			req.AddCookie(cookie)
			if _, ok := s.currentAdminSession(req); ok != (change == "unchanged") {
				t.Fatalf("unexpected session state after %s: %v", change, ok)
			}
			if !s.isAdminToken(cfg.AdminToken) {
				t.Fatal("web login policy affected API access")
			}
			warnings := strings.Join(s.StartupWarnings(), "\n")
			if strings.Contains(warnings, cfg.AdminToken) || strings.Contains(warnings, "token web login is enabled") != (change != "disabled") {
				t.Fatal("unexpected startup warning")
			}
		})
	}
}
