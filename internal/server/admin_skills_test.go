package server

import (
	"archive/zip"
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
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
