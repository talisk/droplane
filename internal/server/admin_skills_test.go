package server

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/talisk/droplane/skill"
)

func TestAdminSkillsConsoleAndDownloads(t *testing.T) {
	const (
		adminTok  = "admin-secret-token-0123456789"
		uploadTok = "upload-only-token-0123456789"
	)
	srv, _ := newTestServer(t, nil)

	// 1. Unauthenticated requests must redirect to /admin and never expose skill content.
	for _, p := range []string{"/admin/skills", "/admin/skills/droplane/download", "/admin/skills/bundle.zip"} {
		req := httptest.NewRequest(http.MethodGet, "https://drop.example.com"+p, nil)
		req.Host = "drop.example.com"
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/admin" {
			t.Fatalf("unauthenticated GET %s: expected 303 -> /admin, got %d loc=%q", p, rec.Code, rec.Header().Get("Location"))
		}
		if strings.Contains(rec.Body.String(), "Droplane Artifact Publisher Skill") {
			t.Fatalf("unauthenticated GET %s leaked skill content", p)
		}
	}

	// 2. Preview subdomain must strictly return 404 for all /admin/skills* routes.
	for _, p := range []string{"/admin/skills", "/admin/skills/droplane/download", "/admin/skills/bundle.zip"} {
		req := httptest.NewRequest(http.MethodGet, "https://probe.p.example.com"+p, nil)
		req.Host = "probe.p.example.com"
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("preview host GET %s: expected 404, got %d", p, rec.Code)
		}
	}

	// 3. Sign in to /admin.
	loginForm := url.Values{"token": {adminTok}}
	loginReq := httptest.NewRequest(http.MethodPost, "/admin/login", strings.NewReader(loginForm.Encode()))
	loginReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	loginRec := httptest.NewRecorder()
	srv.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusSeeOther || len(loginRec.Result().Cookies()) == 0 {
		t.Fatalf("admin login failed: status=%d", loginRec.Code)
	}
	adminCookie := loginRec.Result().Cookies()[0]

	// 4. /admin and /admin/security both expose the Agent Skills nav entry.
	for _, page := range []string{"/admin", "/admin/security"} {
		req := httptest.NewRequest(http.MethodGet, page, nil)
		req.AddCookie(adminCookie)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s failed: %d", page, rec.Code)
		}
		if !strings.Contains(rec.Body.String(), `href="/admin/skills"`) {
			t.Fatalf("GET %s missing /admin/skills navigation entry", page)
		}
	}

	// 5. Authenticated /admin/skills renders all 3 skills, server BaseURL, strict headers, and zero raw secrets.
	skillsReq := httptest.NewRequest(http.MethodGet, "https://drop.example.com/admin/skills", nil)
	skillsReq.Host = "drop.example.com"
	skillsReq.AddCookie(adminCookie)
	skillsRec := httptest.NewRecorder()
	srv.ServeHTTP(skillsRec, skillsReq)
	if skillsRec.Code != http.StatusOK {
		t.Fatalf("GET /admin/skills failed: %d", skillsRec.Code)
	}
	if got := skillsRec.Header().Get("Referrer-Policy"); got != "same-origin" {
		t.Fatalf("expected Referrer-Policy same-origin, got %q", got)
	}
	if got := skillsRec.Header().Get("X-Frame-Options"); got != "DENY" {
		t.Fatalf("expected X-Frame-Options DENY, got %q", got)
	}
	if got := skillsRec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("expected Cache-Control no-store, got %q", got)
	}
	body := skillsRec.Body.String()
	for _, want := range []string{
		"https://drop.example.com",
		"droplane",
		"droplane-manage",
		"droplane-deploy",
		"/admin/skills/bundle.zip",
		"/admin/skills/droplane/download",
		"/admin/skills/droplane-manage/download",
		"/admin/skills/droplane-deploy/download",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("/admin/skills missing %q", want)
		}
	}
	for _, secret := range []string{adminTok, uploadTok} {
		if strings.Contains(body, secret) {
			t.Fatalf("/admin/skills leaked secret token %q", secret)
		}
	}

	// 6. Individual SKILL.md downloads match embedded files and reject unknown slugs.
	for _, entry := range skill.Catalog() {
		req := httptest.NewRequest(http.MethodGet, "/admin/skills/"+entry.Slug+"/download", nil)
		req.AddCookie(adminCookie)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("download %s failed: %d", entry.Slug, rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/markdown") {
			t.Fatalf("download %s unexpected Content-Type %q", entry.Slug, ct)
		}
		if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, entry.Slug+"-SKILL.md") {
			t.Fatalf("download %s unexpected Content-Disposition %q", entry.Slug, cd)
		}
		if rec.Body.String() != entry.Content {
			t.Fatalf("download %s content mismatch", entry.Slug)
		}
		if strings.Contains(rec.Body.String(), adminTok) || strings.Contains(rec.Body.String(), uploadTok) {
			t.Fatalf("download %s leaked secret token", entry.Slug)
		}
	}

	for _, bad := range []string{"/admin/skills/nonexistent/download", "/admin/skills/..%2Fgo.mod/download"} {
		req := httptest.NewRequest(http.MethodGet, bad, nil)
		req.AddCookie(adminCookie)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404 for %s, got %d", bad, rec.Code)
		}
	}

	// 7. ZIP bundle contains all 3 skills with clean relative paths and exact contents.
	zipReq := httptest.NewRequest(http.MethodGet, "/admin/skills/bundle.zip", nil)
	zipReq.AddCookie(adminCookie)
	zipRec := httptest.NewRecorder()
	srv.ServeHTTP(zipRec, zipReq)
	if zipRec.Code != http.StatusOK {
		t.Fatalf("bundle.zip failed: %d", zipRec.Code)
	}
	if ct := zipRec.Header().Get("Content-Type"); ct != "application/zip" {
		t.Fatalf("bundle.zip unexpected Content-Type %q", ct)
	}
	zr, err := zip.NewReader(bytes.NewReader(zipRec.Body.Bytes()), int64(zipRec.Body.Len()))
	if err != nil {
		t.Fatalf("bundle.zip invalid archive: %v", err)
	}
	gotFiles := make(map[string]string, len(zr.File))
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		gotFiles[f.Name] = string(data)
	}
	if len(gotFiles) != 3 {
		t.Fatalf("expected 3 files in bundle.zip, got %d", len(gotFiles))
	}
	for _, entry := range skill.Catalog() {
		if gotFiles[entry.FilePath] != entry.Content {
			t.Fatalf("bundle.zip entry %q content mismatch", entry.FilePath)
		}
	}
}

func TestSkillBindCommand_PortableBashAndEmptyGuard(t *testing.T) {
	srv, _ := newTestServer(t, nil)
	cmdStr := srv.buildSkillBindCommand()
	if strings.Contains(cmdStr, `read -rs "T?`) {
		t.Fatalf("bind command still contains zsh-only read syntax: %s", cmdStr)
	}
	bashBin, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not found")
	}

	// 1. Empty token input must abort non-zero and must NOT create config.toml.
	emptyHome := t.TempDir()
	cEmpty := exec.Command(bashBin, "-c", cmdStr)
	cEmpty.Env = append(os.Environ(), "HOME="+emptyHome)
	cEmpty.Stdin = strings.NewReader("\n")
	if out, runErr := cEmpty.CombinedOutput(); runErr == nil {
		t.Fatalf("expected empty token input to fail in bash, output=%s", string(out))
	}
	if _, statErr := os.Stat(filepath.Join(emptyHome, ".config", "droplane", "config.toml")); !os.IsNotExist(statErr) {
		t.Fatalf("empty token must not write config.toml")
	}

	// 2. Valid token input in bash writes mode 0600 config.toml cleanly.
	okHome := t.TempDir()
	cOK := exec.Command(bashBin, "-c", cmdStr)
	cOK.Env = append(os.Environ(), "HOME="+okHome)
	cOK.Stdin = strings.NewReader("my-valid-upload-token-123456\n")
	if out, runErr := cOK.CombinedOutput(); runErr != nil {
		t.Fatalf("bind command failed in bash: %v\noutput=%s", runErr, string(out))
	}
	cfgPath := filepath.Join(okHome, ".config", "droplane", "config.toml")
	fi, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatalf("expected config.toml written: %v", err)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		t.Fatalf("expected config.toml mode 0600, got %04o", fi.Mode().Perm())
	}
	raw, _ := os.ReadFile(cfgPath)
	if !strings.Contains(string(raw), `server = "https://drop.example.com"`) || !strings.Contains(string(raw), `token = "my-valid-upload-token-123456"`) {
		t.Fatalf("unexpected config.toml content:\n%s", string(raw))
	}
}

func TestAPIWhoAmI_AndPlaceholderPreviewDomainValidation(t *testing.T) {
	srv, _ := newTestServer(t, func(c *Config) {
		c.UploadTokens = []string{"app2+app1:scoped-upload-secret-0123456789"}
	})

	// 1. Unauthenticated / invalid token -> 401.
	for _, hdr := range []string{"", "Bearer bogus-invalid-token-0123456789"} {
		req := httptest.NewRequest(http.MethodGet, "https://drop.example.com/api/v1/auth/whoami", nil)
		req.Host = "drop.example.com"
		if hdr != "" {
			req.Header.Set("Authorization", hdr)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("whoami with %q: expected 401, got %d", hdr, rec.Code)
		}
	}

	// 2. Preview subdomain must still return 404.
	prevReq := httptest.NewRequest(http.MethodGet, "https://probe.p.example.com/api/v1/auth/whoami", nil)
	prevReq.Host = "probe.p.example.com"
	prevReq.Header.Set("Authorization", "Bearer admin-secret-token-0123456789")
	prevRec := httptest.NewRecorder()
	srv.ServeHTTP(prevRec, prevReq)
	if prevRec.Code != http.StatusNotFound {
		t.Fatalf("preview host whoami: expected 404, got %d", prevRec.Code)
	}

	// 3. Admin token -> role=admin, can_resign=true.
	admReq := httptest.NewRequest(http.MethodGet, "https://drop.example.com/api/v1/auth/whoami", nil)
	admReq.Host = "drop.example.com"
	admReq.Header.Set("Authorization", "Bearer admin-secret-token-0123456789")
	admRec := httptest.NewRecorder()
	srv.ServeHTTP(admRec, admReq)
	if admRec.Code != http.StatusOK {
		t.Fatalf("admin whoami: expected 200, got %d (%s)", admRec.Code, admRec.Body.String())
	}
	var admBody map[string]any
	if err := json.Unmarshal(admRec.Body.Bytes(), &admBody); err != nil {
		t.Fatal(err)
	}
	if admBody["role"] != "admin" || admBody["can_resign"] != true {
		t.Fatalf("unexpected admin whoami payload: %+v", admBody)
	}

	// 4. Scoped upload token -> role=upload, sorted allowed_apps.
	upReq := httptest.NewRequest(http.MethodGet, "https://drop.example.com/api/v1/auth/whoami", nil)
	upReq.Host = "drop.example.com"
	upReq.Header.Set("Authorization", "Bearer scoped-upload-secret-0123456789")
	upRec := httptest.NewRecorder()
	srv.ServeHTTP(upRec, upReq)
	if upRec.Code != http.StatusOK {
		t.Fatalf("upload whoami: expected 200, got %d (%s)", upRec.Code, upRec.Body.String())
	}
	var upBody struct {
		Role        string   `json:"role"`
		CanResign   bool     `json:"can_resign"`
		AllowedApps []string `json:"allowed_apps"`
	}
	if err := json.Unmarshal(upRec.Body.Bytes(), &upBody); err != nil {
		t.Fatal(err)
	}
	if upBody.Role != "upload" || upBody.CanResign || len(upBody.AllowedApps) != 2 || upBody.AllowedApps[0] != "app1" || upBody.AllowedApps[1] != "app2" {
		t.Fatalf("unexpected upload whoami payload: %+v", upBody)
	}

	// 5. Real BaseURL + placeholder p.example.com PreviewDomain must be rejected.
	badCfg := Config{
		BaseURL:       "https://drop.myrealteam.dev",
		PreviewDomain: "p.example.com",
		DataDir:       t.TempDir(),
		AdminToken:    "admin-secret-token-0123456789",
	}
	if err := badCfg.Validate(); err == nil || !strings.Contains(err.Error(), "placeholder") {
		t.Fatalf("expected placeholder preview domain error, got %v", err)
	}
	goodCfg := badCfg
	goodCfg.PreviewDomain = "p.myrealteam.dev"
	if err := goodCfg.Validate(); err != nil {
		t.Fatalf("expected valid preview domain to pass, got %v", err)
	}
}
