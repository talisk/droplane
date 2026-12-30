package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/talisk/droplane/internal/model"
	"github.com/talisk/droplane/internal/signer"
	"howett.net/plist"
)

func TestTrollStorePublicationPolicy(t *testing.T) {
	const token = "upload-only-token-0123456789"
	const signToken = "scoped-sign-token-0123456789"
	t.Setenv("DROPLANE_ALLOW_TROLLSTORE", "typo")
	if err := DefaultConfig().Validate(); err == nil || !strings.Contains(err.Error(), "DROPLANE_ALLOW_TROLLSTORE") {
		t.Fatalf("invalid policy should prevent startup, got %v", err)
	}
	t.Setenv("DROPLANE_ALLOW_TROLLSTORE", "")
	if !DefaultConfig().trollStoreAllowed() {
		t.Fatal("unset policy should preserve existing behavior")
	}
	srv, _ := newTestServer(t, func(c *Config) { c.SignTokens = []string{"app:" + signToken} })
	fields := map[string]string{"app": "app", "kind": "ios-trollstore", "silent": "true"}
	ipa := makeSyntheticIPA(t, false)
	initial := multipartUpload(t, srv, token, fields, "Example.tipa", ipa)
	var rel model.ReleaseResponse
	if initial.Code != http.StatusCreated || json.Unmarshal(initial.Body.Bytes(), &rel) != nil || rel.Token == "" {
		t.Fatalf("default policy rejected TrollStore: %d %s", initial.Code, initial.Body.String())
	}
	request := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}
	group := `{"tokens":["` + rel.Token + `"],"silent":true}`
	g := request(http.MethodPost, "/api/v1/groups", group)
	var prior model.ReleaseGroupResponse
	if g.Code != http.StatusCreated || json.Unmarshal(g.Body.Bytes(), &prior) != nil || prior.Token == "" {
		t.Fatalf("could not create initial group: %d %s", g.Code, g.Body.String())
	}

	t.Setenv("DROPLANE_ALLOW_TROLLSTORE", "false")
	srv.cfg.AllowTrollStore = DefaultConfig().AllowTrollStore
	if rec := request(http.MethodGet, "/api/v1/auth/whoami", ""); !strings.Contains(rec.Body.String(), `"allow_trollstore":false`) {
		t.Fatalf("missing publishing policy: %s", rec.Body.String())
	}
	fields["kind"] = "  IOS-TrollStore  "
	for _, bearer := range []string{token, signToken, srv.cfg.AdminToken} {
		if rec := multipartUpload(t, srv, bearer, fields, "Example.ipa", ipa); rec.Code != http.StatusForbidden {
			t.Fatalf("expected denied multipart request, got %d %s", rec.Code, rec.Body.String())
		}
	}
	if rec := request(http.MethodPost, "/api/v1/releases", `{"app":"app","kind":"ios-trollstore"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("expected denied JSON request, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := request(http.MethodPost, "/api/v1/groups", group); rec.Code != http.StatusForbidden {
		t.Fatalf("expected denied regrouping, got %d %s", rec.Code, rec.Body.String())
	}
	for _, path := range []string{"/g/" + prior.Token, "/r/" + rel.Token} {
		if rec := request(http.MethodGet, path, ""); rec.Code != http.StatusOK {
			t.Fatalf("publication policy affected existing link %s: %d", path, rec.Code)
		}
	}
	fields["kind"] = "ios-adhoc"
	if rec := multipartUpload(t, srv, token, fields, "Example.ipa", makeSyntheticIPA(t, true)); rec.Code != http.StatusCreated {
		t.Fatalf("policy affected Ad Hoc: %d %s", rec.Code, rec.Body.String())
	}
	if rec := request(http.MethodPost, "/api/v1/releases", `{"app":"app","kind":"ios-testflight","external_url":"https://testflight.apple.com/join/abcd1234","silent":true}`); rec.Code != http.StatusCreated {
		t.Fatalf("policy affected TestFlight: %d %s", rec.Code, rec.Body.String())
	}
}

func TestSigningMaterialWarningsAndRuntimeChecks(t *testing.T) {
	tmp := t.TempDir()
	z := signer.ZSignConfig{
		P12Path:       filepath.Join(tmp, "test-key.pem"),
		ProvisionPath: filepath.Join(tmp, "profile.mobileprovision"),
		BinaryPath:    filepath.Join(tmp, "must-not-run"),
	}
	if err := os.WriteFile(z.P12Path, []byte("fixture-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	const token = "unscoped-sign-token-0123456789"
	srv, now := newTestServer(t, func(c *Config) {
		c.SignTokens = []string{token}
		c.ZSign = z
	})
	writeProfile := func(expiry time.Time) {
		t.Helper()
		data := map[string]any{
			"TeamIdentifier": []string{"TEAM123456"},
			"Entitlements":   map[string]any{"application-identifier": "TEAM123456.com.corp.*"},
		}
		if !expiry.IsZero() {
			data["ExpirationDate"] = expiry
		}
		raw, err := plist.Marshal(data, plist.XMLFormat)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(z.ProvisionPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeProfile(now.Add(time.Hour))
	if _, err := z.CheckSigningMaterial(*now); err != nil {
		t.Fatalf("valid material rejected: %v", err)
	}
	warnings := strings.Join(srv.StartupWarnings(), "\n")
	for _, expected := range []string{"DROPLANE_SIGN_TOKENS", "DROPLANE_ZSIGN_APP_BUNDLES", "DROPLANE_ZSIGN_ALLOWED_TEAM_IDS"} {
		if !strings.Contains(warnings, expected) {
			t.Errorf("expected startup warning about %s, got %s", expected, warnings)
		}
	}
	assertRejected := func(reason string) {
		t.Helper()
		warnings := strings.Join(srv.StartupWarnings(), "\n")
		if !strings.Contains(warnings, reason) || strings.Contains(warnings, tmp) || strings.Contains(warnings, token) {
			t.Fatalf("missing or unsafe startup warning: %s", warnings)
		}
		rec := multipartUpload(t, srv, token, map[string]string{
			"app": "app", "kind": "ios-adhoc", "resign": "true", "silent": "true",
		}, "app.ipa", makeSignedAdHocIPA(t, "com.corp.demo"))
		if rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), tmp) || strings.Contains(rec.Body.String(), reason) {
			t.Fatalf("expected generic refusal before signing: %d %s", rec.Code, rec.Body.String())
		}
	}
	*now = now.Add(time.Hour)
	assertRejected("ExpirationDate")
	writeProfile(time.Time{})
	assertRejected("ExpirationDate")
	writeProfile(now.Add(time.Hour))
	if runtime.GOOS != "windows" {
		if err := os.Chmod(z.P12Path, 0o640); err != nil {
			t.Fatal(err)
		}
		assertRejected("owner-only")
		if err := os.Chmod(z.P12Path, 0o400); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(z.ProvisionPath, 0o620); err != nil {
			t.Fatal(err)
		}
		assertRejected("writable by group")
	}
	if err := os.Remove(z.ProvisionPath); err != nil {
		t.Fatal(err)
	}
	assertRejected("regular file")
}
