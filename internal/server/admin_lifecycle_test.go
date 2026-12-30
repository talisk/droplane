package server

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/talisk/droplane/internal/auth"
	"github.com/talisk/droplane/internal/store"
)

func TestAdminRecoveryRevocationAndLogout(t *testing.T) {
	s, now := newTestServer(t, func(c *Config) {
		c.AdminUsername = "tester"
		c.AdminPassword = "local-test-fixture"
		c.GCInterval = 0
	})
	ctx := t.Context()
	secret, err := auth.GenerateTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := s.sealTOTPSecret(secret)
	if err != nil {
		t.Fatal(err)
	}
	oldCodes, oldHashes, err := auth.GenerateRecoveryCodes(8)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.store.EnableAdminTOTP(ctx, sealed, 0, oldHashes, *now); err != nil {
		t.Fatal(err)
	}
	acc, err := s.store.GetAdminAccount(ctx)
	if err != nil {
		t.Fatal(err)
	}
	issue := func() (*store.AdminSession, *http.Cookie) {
		t.Helper()
		rec := httptest.NewRecorder()
		sess, err := s.issueAdminSession(rec, httptest.NewRequest("POST", "/admin/login", nil), "tester", "tester", "password+totp", acc.CredentialVersion)
		if err != nil {
			t.Fatal(err)
		}
		ck := findCookie(rec.Result().Cookies(), cookieAdminSession)
		if ck == nil || !ck.HttpOnly || !ck.Secure || ck.Domain != "" || ck.Path != "/" || !strings.HasPrefix(ck.Name, "__Host-") {
			t.Fatal("expected secure host-bound session")
		}
		return sess, ck
	}
	session, cookie := issue()
	other, _ := issue()
	send := func(path string, values url.Values) *httptest.ResponseRecorder {
		t.Helper()
		method := http.MethodGet
		if values != nil {
			method = http.MethodPost
			values.Set("_csrf", session.CSRFToken)
		}
		req := httptest.NewRequest(method, s.cfg.BaseURL+path, strings.NewReader(values.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", s.cfg.BaseURL)
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		return rec
	}
	post := func(path string, v url.Values, success bool) *httptest.ResponseRecorder {
		t.Helper()
		rec := send(path, v)
		loc, err := rec.Result().Location()
		if err != nil || rec.Code != http.StatusSeeOther || success == (loc.Query().Get("err") != "") {
			t.Fatalf("%s: %d %s", path, rec.Code, rec.Header().Get("Location"))
		}
		return rec
	}
	seen := map[string]bool{}
	for _, path := range []string{"/admin", "/admin/skills", "/admin/security", "/admin"} {
		rec := send(path, nil)
		csp := rec.Header().Get("Content-Security-Policy")
		nonce := regexp.MustCompile(`script-src 'nonce-([^']+)'`).FindStringSubmatch(csp)
		page := rec.Body.String()
		if rec.Code != http.StatusOK || len(nonce) != 2 || seen[nonce[1]] || !strings.Contains(page, `<script nonce="`+nonce[1]+`">`) || strings.Contains(page, "onsubmit=") || strings.Contains(page, "onclick=") {
			t.Fatalf("unexpected admin script policy or template for %s", path)
		}
		seen[nonce[1]] = true
		if path == "/admin" && !strings.Contains(page, "自动清理已关闭") {
			t.Fatal("incorrect GC interval")
		}
	}
	post("/admin/gc", url.Values{}, true)
	revoke := func(ok bool) {
		post("/admin/security/sessions/revoke", url.Values{"token_hash": {other.TokenHash}}, ok)
	}
	revoke(true)
	revoke(false)
	code, _, err := auth.GenerateTOTPCode(secret, *now)
	if err != nil {
		t.Fatal(err)
	}
	post("/admin/security/2fa/recovery", url.Values{"code": {"invalid"}}, false)
	rotated := post("/admin/security/2fa/recovery", url.Values{"code": {code}}, true)
	flash := findCookie(rotated.Result().Cookies(), cookieRecoveryFlash)
	if flash == nil {
		t.Fatal("missing recovery codes")
	}
	var payload recoveryFlashPayload
	if err := auth.OpenJSON(s.cfg.AdminToken, "admin-rc-flash", flash.Value, *now, &payload); err == nil {
		t.Fatal("admin API token could read flash cookie")
	}
	if err := auth.OpenJSON(s.cookieKey, "admin-rc-flash", flash.Value, *now, &payload); err != nil || len(payload.Codes) != 8 {
		t.Fatalf("invalid flash: %v", err)
	}
	post("/admin/security/2fa/recovery", url.Values{"code": {code}}, false)
	post("/admin/security/2fa/disable", url.Values{"code": {oldCodes[0]}}, false)
	post("/admin/security/2fa/disable", url.Values{"code": {payload.Codes[0]}}, true)
	acc, err = s.store.GetAdminAccount(ctx)
	if err != nil || acc.TOTPEnabled || len(acc.RecoveryHashes) != 0 {
		t.Fatal("expected TOTP and recovery hashes cleared")
	}
	logout := post("/admin/logout", url.Values{}, true)
	var cleared *http.Cookie
	for _, c := range logout.Result().Cookies() {
		if c.Name == cookieAdminSession {
			cleared = c
		}
	}
	if cleared == nil || cleared.MaxAge >= 0 || cleared.Path != "/" || !cleared.Secure {
		t.Fatal("session cookie not cleared")
	}
	if _, err := s.store.GetAdminSession(ctx, session.TokenHash, *now); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("logout did not revoke session")
	}
	if rec := send("/admin/gc", url.Values{}); rec.Code != http.StatusUnauthorized {
		t.Fatal("old session still works")
	}
}

func TestLoopbackCookieScope(t *testing.T) {
	s, _ := newTestServer(t, func(c *Config) { c.BaseURL = "http://127.0.0.1:8090"; c.PreviewDomain = "" })
	rec := httptest.NewRecorder()
	_, err := s.issueAdminSession(rec, httptest.NewRequest("POST", "/admin/login", nil), "tester", "tester", "token", 0)
	if err != nil {
		t.Fatal(err)
	}
	cookie := findCookie(rec.Result().Cookies(), "droplane_admin")
	if cookie == nil || cookie.Path != "/admin" || cookie.Secure || !cookie.HttpOnly {
		t.Fatal("loopback session cookie invalid")
	}
	req := httptest.NewRequest("GET", "/admin", nil)
	req.AddCookie(cookie)
	if _, ok := s.currentAdminSession(req); !ok {
		t.Fatal("loopback session not readable")
	}
}
