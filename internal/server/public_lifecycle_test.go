package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/talisk/droplane/internal/model"
)

func TestGroupGoneReasonAndIconLifecycle(t *testing.T) {
	s, now := newTestServer(t, nil)
	get := func(path string) *httptest.ResponseRecorder {
		res := httptest.NewRecorder()
		s.ServeHTTP(res, httptest.NewRequest(http.MethodGet, path, nil))
		return res
	}
	token := func() string {
		tok, err := model.GenerateToken()
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	exp := now.Add(time.Hour)
	rel := model.Release{Token: token(), AppSlug: "test", Kind: model.KindAndroid, CreatedAt: *now, ExpiresAt: &exp, HasIcon: true}
	if err := s.store.Create(t.Context(), &rel); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(s.artifactDir(rel.Token), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.artifactDir(rel.Token), "icon.png"), []byte("icon"), 0600); err != nil {
		t.Fatal(err)
	}
	if rec := get("/i/" + rel.Token); rec.Code != 200 || rec.Body.String() != "icon" || rec.Header().Get("Content-Type") != "image/png" || !strings.Contains(rec.Header().Get("Cache-Control"), "no-store") {
		t.Fatal("unexpected icon response")
	}
	revoked := model.Release{Token: token(), AppSlug: "test", Kind: model.KindWeb, CreatedAt: *now, RevokedAt: now}
	if err := s.store.Create(t.Context(), &revoked); err != nil {
		t.Fatal(err)
	}
	*now = exp
	if rec := get("/i/" + rel.Token); rec.Code != 410 {
		t.Fatal("expired icon still available")
	}
	for _, tc := range []struct {
		children []string
		want     string
	}{
		{[]string{rel.Token}, "已过期"},
		{[]string{revoked.Token}, "已被撤销"},
		{[]string{revoked.Token, rel.Token}, "已无可用版本"},
		{[]string{token()}, "已无可用版本"},
	} {
		g := model.ReleaseGroup{Token: token(), AppSlug: "test", CreatedAt: *now, ReleaseTokens: tc.children}
		if err := s.store.CreateGroup(t.Context(), &g); err != nil {
			t.Fatal(err)
		}
		rec := get("/g/" + g.Token)
		if rec.Code != 410 || !strings.Contains(rec.Body.String(), tc.want) || !strings.Contains(rec.Header().Get("Cache-Control"), "no-store") {
			t.Fatalf("expected 410 and %q, got %d", tc.want, rec.Code)
		}
	}
}

func TestRejectOversizedArtifactNames(t *testing.T) {
	s, _ := newTestServer(t, nil)
	for _, name := range []string{strings.Repeat("a", 256) + ".ipa", strings.Repeat("b", 254)} {
		rec := multipartUpload(t, s, s.cfg.AdminToken, map[string]string{"app": "example", "kind": "ios-adhoc"}, name, makeSyntheticIPA(t, true))
		if rec.Code != 400 || !strings.Contains(rec.Body.String(), "filename") {
			t.Fatalf("filename error: %d %s", rec.Code, rec.Body.String())
		}
	}
}
