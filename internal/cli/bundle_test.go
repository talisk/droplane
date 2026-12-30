package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/talisk/droplane/internal/model"
	"github.com/talisk/droplane/internal/server"
)

const (
	bundleAdmin  = "cli-bundle-admin-0123456789abcdef"
	bundleUpload = "cli-bundle-upload-0123456789abcdef"
	bundleSign   = "cli-bundle-sign-0123456789abcdef"
	bundleTFURL  = "https://testflight.apple.com/join/Bundle02"
)

func TestBundleCompensation(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("DROPLANE_CA_FILE", "")
	web := t.TempDir()
	if err := os.WriteFile(filepath.Join(web, "index.html"), []byte("<p>demo</p>"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, token, failure, message       string
		wantDeletes, wantActive, wantGroups int
	}{
		{"second upload rejected", bundleAdmin, "quota", "HTTP 507", 1, 0, 0},
		{"second response lost", bundleAdmin, "upload-lost", "upload may have succeeded", 1, 1, 0},
		{"group rejected", bundleAdmin, "reject", "access revoked and files deleted", 2, 0, 0},
		{"restricted uploader", bundleUpload, "reject", "verified admin token", 0, 2, 0},
		{"restricted signer", bundleSign, "reject", "verified admin token", 0, 2, 0},
		{"no whoami", bundleAdmin, "legacy", "verified admin token", 0, 2, 0},
		{"partial cleanup", bundleAdmin, "partial", "revocation unconfirmed", 2, 1, 0},
		{"failed redirect after commit", bundleAdmin, "redirect", "Group creation outcome unknown", 0, 2, 1},
		{"group response lost", bundleAdmin, "group-lost", "Group creation outcome unknown", 0, 2, 1},
		{"gateway error after commit", bundleAdmin, "bad-gateway", "Group creation outcome unknown", 0, 2, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, err := server.New(server.Config{
				ListenAddr: "127.0.0.1:0", BaseURL: "http://127.0.0.1", DataDir: t.TempDir(),
				AdminToken: bundleAdmin, UploadTokens: []string{"demo:" + bundleUpload}, SignTokens: []string{"demo:" + bundleSign},
				MaxStorageBytes: 100 << 20, MaxUploadBytes: 10 << 20, MaxWebExtractSize: 10 << 20, MaxWebFiles: 500,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer srv.Close()
			var deletes, creates atomic.Int32
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// Intercept only the failing operation. For ambiguous results, let
				// the real handler commit before discarding or replacing its response.
				switch {
				case r.URL.Path == "/api/v1/auth/whoami" && tc.failure == "legacy":
					http.NotFound(w, r)
					return
				case r.Method == http.MethodPost && r.URL.Path == "/api/v1/releases" && creates.Add(1) == 2:
					switch tc.failure {
					case "quota":
						http.Error(w, "insufficient storage", http.StatusInsufficientStorage)
						return
					case "upload-lost":
						srv.ServeHTTP(httptest.NewRecorder(), r)
						w.WriteHeader(http.StatusCreated)
						_, _ = io.WriteString(w, "{}")
						return
					}
				case r.Method == http.MethodPost && r.URL.Path == "/api/v1/groups":
					if tc.failure == "redirect" {
						srv.ServeHTTP(httptest.NewRecorder(), r)
						http.Redirect(w, r, "/missing", http.StatusSeeOther)
						return
					}
					if tc.failure == "group-lost" || tc.failure == "bad-gateway" {
						srv.ServeHTTP(httptest.NewRecorder(), r)
						if tc.failure == "bad-gateway" {
							w.WriteHeader(http.StatusBadGateway)
						} else {
							w.WriteHeader(http.StatusCreated)
						}
						_, _ = io.WriteString(w, "{}")
						return
					}
					// The real API can echo child tokens in group validation errors.
					var g CreateGroupParams
					if err := json.NewDecoder(r.Body).Decode(&g); err != nil || len(g.Tokens) != 2 {
						t.Errorf("invalid group request: %v", err)
					}
					w.WriteHeader(http.StatusBadRequest)
					_ = json.NewEncoder(w).Encode(map[string]string{"error": strings.Join(g.Tokens, " ") + " " + tc.token})
					return
				case r.Method == http.MethodDelete:
					if deletes.Add(1) == 1 && tc.failure == "partial" {
						http.Error(w, r.URL.Path, http.StatusInternalServerError)
						return
					}
				}
				srv.ServeHTTP(w, r)
			}))
			defer ts.Close()
			var out, diag bytes.Buffer
			code := Run([]string{"publish", "bundle", "--server", ts.URL, "--token", tc.token, "--app", "demo", "--ios-testflight-url", bundleTFURL, "--skip-asc-upload", "--web", web, "--json"}, &out, &diag)
			if code == 0 || out.Len() != 0 || !strings.Contains(diag.String(), tc.message) || int(deletes.Load()) != tc.wantDeletes {
				t.Fatalf("code=%d deletes=%d stdout=%q stderr=%q", code, deletes.Load(), out.String(), diag.String())
			}
			admin := NewClient(ts.URL, bundleAdmin)
			list, err := admin.ListReleases(t.Context(), "demo", "", true, 20)
			if err != nil {
				t.Fatal(err)
			}
			count := 0
			for _, r := range list {
				if r.RevokedAt == nil {
					count++
				}
				if strings.Contains(diag.String(), r.Token) || strings.Contains(diag.String(), tc.token) || strings.Contains(diag.String(), bundleTFURL) {
					t.Fatal("sensitive details in stderr")
				}
				if tc.failure != "upload-lost" && !strings.Contains(diag.String(), r.Token[:6]) {
					t.Fatal("missing short release identifier")
				}
			}
			if count != tc.wantActive || len(list) == 0 {
				t.Fatalf("unexpected active releases=%d, total=%d", count, len(list))
			}
			if tc.wantActive > 0 && !strings.Contains(diag.String(), "droplane list --app demo") {
				t.Fatal("missing recovery instructions")
			}
			// Check actual group state independently, including that a lost
			// response did not cause revocation of an already-live group.
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, ts.URL+"/api/v1/groups?app=demo", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+bundleAdmin)
			resp, err := ts.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			var result struct {
				Groups []model.ReleaseGroupResponse `json:"groups"`
			}
			if err := json.NewDecoder(resp.Body).Decode(&result); err != nil || resp.StatusCode != 200 || len(result.Groups) != tc.wantGroups {
				t.Fatalf("list groups HTTP %d: %d groups, err=%v", resp.StatusCode, len(result.Groups), err)
			}
			if tc.wantGroups > 0 && len(result.Groups[0].Releases) != 2 {
				t.Fatal("committed group lost its children")
			}
		})
	}
}

func TestBundlePreflightAndRemoteIPA(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("DROPLANE_CA_FILE", "")
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/api/v1/auth/whoami" {
			t.Error("unexpected mutation before preflight")
		}
		_, _ = io.WriteString(w, `{"authenticated":true,"role":"upload","allowed_apps":["demo"]}`)
	}))
	defer s.Close()
	t.Setenv("DROPLANE_SERVER", s.URL)
	t.Setenv("DROPLANE_TOKEN", bundleUpload)
	dir := t.TempDir()
	for _, base := range []string{"app.xcarchive", "app.app", "fake.ipa"} {
		path := filepath.Join(dir, base)
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{
			{"publish", "ios", path, "--mode", "adhoc", "--resign-remote", "--dry-run"},
			{"publish", "bundle", "--ios-adhoc", path, "--resign-remote", "--app", "demo"},
		} {
			var diag bytes.Buffer
			if Run(args, io.Discard, &diag) == 0 || !strings.Contains(diag.String(), "--resign-remote requires a .ipa file") {
				t.Errorf("remote input %s: %s", base, diag.String())
			}
		}
	}
	ipa := filepath.Join(dir, "valid.ipa")
	writeSyntheticIPAToFile(t, ipa, false)
	var diag bytes.Buffer
	if Run([]string{"publish", "ios", ipa, "--mode", "adhoc", "--resign-remote", "--dry-run"}, io.Discard, &diag) != 0 {
		t.Fatal(diag.String())
	}
	for _, tc := range []struct {
		extra []string
		want  string
	}{
		{[]string{"--web", filepath.Join(dir, "missing")}, "web artifact error"},
		{[]string{"--android", ipa}, "android artifact error"},
		{[]string{"--app", "wrong"}, "not authorized for app"},
		{[]string{"--ttl", "bad"}, "duration"},
		{[]string{"--ios-adhoc", ipa, "--resign-remote"}, "resigning"},
		{[]string{"--ios-trollstore", filepath.Join(dir, "missing.tipa")}, "preparing TrollStore"},
	} {
		diag.Reset()
		args := append([]string{"publish", "bundle", "--app", "demo", "--skip-asc-upload", "--ios-testflight-url", bundleTFURL}, tc.extra...)
		if Run(args, io.Discard, &diag) == 0 || !strings.Contains(diag.String(), tc.want) {
			t.Errorf("%v: %s", tc.extra, diag.String())
		}
	}
}

func TestMultipartUploadContentLength(t *testing.T) {
	t.Parallel()
	payload := bytes.Repeat([]byte("\x00\r\n--binary\xff"), 100000)
	path := filepath.Join(t.TempDir(), "large.ipa")
	if err := os.WriteFile(path, payload, 0600); err != nil {
		t.Fatal(err)
	}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength <= int64(len(payload)) || len(r.TransferEncoding) > 0 {
			t.Errorf("invalid multipart length %d / %v", r.ContentLength, r.TransferEncoding)
		}
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			t.Error(err)
			return
		}
		defer r.MultipartForm.RemoveAll()
		f, h, err := r.FormFile("file")
		if err != nil {
			t.Error(err)
			return
		}
		defer f.Close()
		b, err := io.ReadAll(f)
		if err != nil || !bytes.Equal(b, payload) || h.Filename != "large.ipa" {
			t.Error("unexpected file content")
		}
		if r.FormValue("app") != "demo" || r.FormValue("notes") != "多平台\nrelease" || r.FormValue("resign") != "true" || r.FormValue("silent") != "true" {
			t.Error("missing fields")
		}
		_ = json.NewEncoder(w).Encode(model.Release{Token: strings.Repeat("a", 26)})
	}))
	defer s.Close()
	_, err := NewClient(s.URL, bundleAdmin).CreateRelease(t.Context(), UploadParams{App: "demo", Kind: model.KindIOSAdHoc, FilePath: path, Notes: "多平台\nrelease", Resign: true, Silent: true})
	if err != nil {
		t.Fatal(err)
	}
}

func TestCLIRejectsExampleSecrets(t *testing.T) {
	t.Parallel()
	for _, tok := range []string{"<random-48-hex-chars>", "random-48-hex-chars", "secret-<notconfigured>", "${DROPLANE_TOKEN}"} {
		if _, _, err := ResolveServerAndToken(GlobalConfig{}, "https://example.com", tok); err == nil || strings.Contains(err.Error(), tok) {
			t.Fatal("CLI accepted or echoed a template value")
		}
		if err := NewClient("https://example.com", tok).validateAuthenticatedRequest(); err == nil || strings.Contains(err.Error(), tok) {
			t.Fatal("API client accepted or echoed a template value")
		}
	}
}
