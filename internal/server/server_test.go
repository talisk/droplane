package server

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"howett.net/plist"

	"github.com/talisk/droplane/internal/model"
)

func newTestServer(t *testing.T, customize func(*Config)) (*Server, *time.Time) {
	t.Helper()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	cfg := Config{
		ListenAddr:        "127.0.0.1:0",
		BaseURL:           "https://drop.example.com",
		PreviewDomain:     "p.example.com",
		DataDir:           t.TempDir(),
		AdminToken:        "admin-secret-token-0123456789",
		UploadTokens:      []string{"upload-only-token-0123456789"},
		DefaultTTL:        7 * 24 * time.Hour,
		MaxUploadBytes:    50 << 20,
		MaxWebExtractSize: 20 << 20,
		MaxWebFiles:       500,
		MaxStorageBytes:   100 << 20,
		MaxReleasesPerApp: 10,
	}
	if customize != nil {
		customize(&cfg)
	}
	srv, err := New(cfg)
	if err != nil {
		t.Fatalf("server.New failed: %v", err)
	}
	srv.now = func() time.Time { return now }
	t.Cleanup(func() { _ = srv.Close() })
	return srv, &now
}

func makeZipBytes(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, data := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func multipartUpload(t *testing.T, srv http.Handler, bearer string, fields map[string]string, fileName string, fileData []byte) *httptest.ResponseRecorder {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	for k, v := range fields {
		if err := mw.WriteField(k, v); err != nil {
			t.Fatal(err)
		}
	}
	if fileName != "" {
		fw, err := mw.CreateFormFile("file", fileName)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write(fileData); err != nil {
			t.Fatal(err)
		}
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/releases", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	return rec
}

func makeSyntheticIPA(t *testing.T, withAdHoc bool) []byte {
	t.Helper()
	infoBytes, _ := plist.Marshal(map[string]any{
		"CFBundleDisplayName":        "TestIOS",
		"CFBundleIdentifier":         "com.example.testios",
		"CFBundleShortVersionString": "1.5.0",
		"CFBundleVersion":            "105",
		"MinimumOSVersion":           "16.0",
	}, plist.BinaryFormat)
	files := map[string][]byte{
		"Payload/TestIOS.app/Info.plist": infoBytes,
	}
	if withAdHoc {
		provXML, _ := plist.MarshalIndent(map[string]any{
			"Name":               "Test AdHoc",
			"TeamName":           "My Team",
			"ExpirationDate":     time.Date(2027, 12, 1, 0, 0, 0, 0, time.UTC),
			"ProvisionedDevices": []string{"00008110-AAAA1111", "00008110-BBBB2222"},
		}, plist.XMLFormat, "  ")
		files["Payload/TestIOS.app/embedded.mobileprovision"] = append([]byte("CMS"), provXML...)
	}
	return makeZipBytes(t, files)
}

func TestSecurityAndAuthBoundaries(t *testing.T) {
	srv, _ := newTestServer(t, nil)

	// Root returns 404 (no public release enumeration).
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected GET / = 404, got %d", rec.Code)
	}

	// Healthz returns 200 without leaking secrets.
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "secret") {
		t.Fatalf("unexpected /healthz: %d %s", rec.Code, rec.Body.String())
	}

	// Unauthenticated API rejected.
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/releases", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rec.Code)
	}

	// Upload-only token cannot list or access stats.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/releases", nil)
	req.Header.Set("Authorization", "Bearer upload-only-token-0123456789")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected upload-only token rejected on list, got %d", rec.Code)
	}

	// Upload-only token CAN upload a TestFlight release.
	tfReq := httptest.NewRequest(http.MethodPost, "/api/v1/releases", strings.NewReader(`{
		"app":"demo","kind":"ios-testflight","version":"1.0","external_url":"https://testflight.apple.com/join/ABCD1234"
	}`))
	tfReq.Header.Set("Content-Type", "application/json")
	tfReq.Header.Set("Authorization", "Bearer upload-only-token-0123456789")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, tfReq)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 for upload-only token, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestWebPreviewSubdomainSPASecurityAndLifecycle(t *testing.T) {
	srv, now := newTestServer(t, nil)

	// Reject Zip Slip
	evilZip := makeZipBytes(t, map[string][]byte{
		"index.html":    []byte("ok"),
		"../../evil.sh": []byte("rm -rf /"),
	})
	rec := multipartUpload(t, srv, "admin-secret-token-0123456789", map[string]string{
		"app": "web-app", "kind": "web",
	}, "site.zip", evilZip)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on Zip Slip, got %d: %s", rec.Code, rec.Body.String())
	}

	// Valid Web upload
	siteZip := makeZipBytes(t, map[string][]byte{
		"dist/index.html":    []byte("<!doctype html><h1>SPA Home</h1>"),
		"dist/assets/app.js": []byte("window.ok=1;"),
	})
	rec = multipartUpload(t, srv, "admin-secret-token-0123456789", map[string]string{
		"app": "web-app", "kind": "web", "ttl": "2h", "notes": "hello preview",
	}, "dist.zip", siteZip)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 for web upload, got %d: %s", rec.Code, rec.Body.String())
	}
	var created model.ReleaseResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	expectedSubdomainURL := "https://" + created.Token + ".p.example.com/"
	if created.URLs.WebPreviewURL != expectedSubdomainURL {
		t.Fatalf("unexpected web preview URL: got %q want %q", created.URLs.WebPreviewURL, expectedSubdomainURL)
	}

	// Wildcard subdomain root serves index.html with privacy headers.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = created.Token + ".p.example.com"
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "SPA Home") {
		t.Fatalf("unexpected subdomain root response: %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Header().Get("X-Robots-Tag"), "noindex") {
		t.Fatal("missing X-Robots-Tag noindex header")
	}

	// Wildcard subdomain SPA route falls back to index.html.
	req = httptest.NewRequest(http.MethodGet, "/settings/profile", nil)
	req.Host = created.Token + ".p.example.com"
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "SPA Home") {
		t.Fatalf("expected SPA fallback 200, got %d", rec.Code)
	}

	// Wildcard subdomain missing JS asset returns 404 (not index.html).
	req = httptest.NewRequest(http.MethodGet, "/assets/missing.js", nil)
	req.Host = created.Token + ".p.example.com"
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing static asset, got %d", rec.Code)
	}

	// Origin isolation: /admin, /healthz, /api on wildcard preview hosts (valid, invalid,
	// nested, or apex preview domain) must NEVER fall through to the primary Droplane mux.
	for _, tc := range []struct {
		host string
		path string
		want int
	}{
		{created.Token + ".p.example.com", "/admin", http.StatusOK}, // SPA fallback returns app HTML, never admin panel
		{"probe.p.example.com", "/admin", http.StatusNotFound},
		{"probe.p.example.com", "/healthz", http.StatusNotFound},
		{"probe.p.example.com", "/api/v1/releases", http.StatusNotFound},
		{"a.b.p.example.com", "/admin", http.StatusNotFound},
		{"p.example.com", "/admin", http.StatusNotFound},
	} {
		req = httptest.NewRequest(http.MethodGet, tc.path, nil)
		req.Host = tc.host
		rec = httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Fatalf("host=%s path=%s: expected HTTP %d, got %d", tc.host, tc.path, tc.want, rec.Code)
		}
		if strings.Contains(rec.Body.String(), "DROPLANE_ADMIN_TOKEN") {
			t.Fatalf("origin isolation breach on host=%s path=%s: served admin login page", tc.host, tc.path)
		}
	}

	// Advance clock past TTL -> 410 Gone + GC reclaims disk files.
	*now = now.Add(3 * time.Hour)
	req = httptest.NewRequest(http.MethodGet, "/r/"+created.Token, nil)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusGone {
		t.Fatalf("expected 410 Gone after TTL expiration, got %d", rec.Code)
	}

	gcReq := httptest.NewRequest(http.MethodPost, "/api/v1/gc", nil)
	gcReq.Header.Set("Authorization", "Bearer admin-secret-token-0123456789")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, gcReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("GC failed: %d %s", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(srv.artifactDir(created.Token)); !os.IsNotExist(err) {
		t.Fatal("expected GC to delete expired artifact directory")
	}
}

func TestAllMobileModes_Android_AdHoc_TrollStore_TestFlight(t *testing.T) {
	var barkCalls atomic.Int32
	barkSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		barkCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer barkSrv.Close()

	srv, _ := newTestServer(t, func(c *Config) {
		c.BarkURL = barkSrv.URL + "/fakekey"
	})

	// 1. iOS Ad-Hoc
	adhocRec := multipartUpload(t, srv, "admin-secret-token-0123456789", map[string]string{
		"app": "my-ios", "kind": "ios-adhoc", "notes": "AdHoc build",
	}, "MyApp.ipa", makeSyntheticIPA(t, true))
	if adhocRec.Code != http.StatusCreated {
		t.Fatalf("AdHoc upload failed: %d %s", adhocRec.Code, adhocRec.Body.String())
	}
	var adhoc model.ReleaseResponse
	_ = json.Unmarshal(adhocRec.Body.Bytes(), &adhoc)
	if !strings.HasPrefix(adhoc.URLs.InstallURL, "itms-services://?action=download-manifest&url=") {
		t.Fatalf("unexpected AdHoc install URL: %s", adhoc.URLs.InstallURL)
	}

	// Verify landing page + manifest.plist + QR PNG + HEAD/GET download
	rRec := httptest.NewRecorder()
	srv.ServeHTTP(rRec, httptest.NewRequest(http.MethodGet, "/r/"+adhoc.Token, nil))
	if rRec.Code != http.StatusOK || !strings.Contains(rRec.Body.String(), "itms-services://") || !strings.Contains(rRec.Body.String(), "…1111") {
		t.Fatalf("unexpected AdHoc landing page: code=%d", rRec.Code)
	}

	mRec := httptest.NewRecorder()
	srv.ServeHTTP(mRec, httptest.NewRequest(http.MethodGet, "/m/"+adhoc.Token+"/manifest.plist", nil))
	if mRec.Code != http.StatusOK || !strings.Contains(mRec.Body.String(), "com.example.testios") {
		t.Fatalf("unexpected manifest.plist: %d %s", mRec.Code, mRec.Body.String())
	}

	dRec := httptest.NewRecorder()
	srv.ServeHTTP(dRec, httptest.NewRequest(http.MethodGet, "/d/"+adhoc.Token+"/"+adhoc.FileName, nil))
	if dRec.Code != http.StatusOK || dRec.Body.Len() == 0 {
		t.Fatalf("IPA download failed: %d", dRec.Code)
	}

	qRec := httptest.NewRecorder()
	srv.ServeHTTP(qRec, httptest.NewRequest(http.MethodGet, "/q/"+adhoc.Token+".png", nil))
	if qRec.Code != http.StatusOK || qRec.Header().Get("Content-Type") != "image/png" {
		t.Fatalf("QR PNG failed: %d", qRec.Code)
	}
	if !strings.HasSuffix(adhoc.URLs.QRInstallPNGURL, "/q/"+adhoc.Token+".png?target=install") {
		t.Fatalf("unexpected QRInstallPNGURL: %q", adhoc.URLs.QRInstallPNGURL)
	}
	qiRec := httptest.NewRecorder()
	srv.ServeHTTP(qiRec, httptest.NewRequest(http.MethodGet, "/q/"+adhoc.Token+".png?target=install", nil))
	if qiRec.Code != http.StatusOK || qiRec.Header().Get("Content-Type") != "image/png" || bytes.Equal(qiRec.Body.Bytes(), qRec.Body.Bytes()) {
		t.Fatalf("install QR PNG failed or identical to landing QR: code=%d", qiRec.Code)
	}

	// 2. iOS TrollStore
	trollRec := multipartUpload(t, srv, "admin-secret-token-0123456789", map[string]string{
		"app": "my-ios", "kind": "ios-trollstore",
	}, "MyApp.tipa", makeSyntheticIPA(t, false))
	if trollRec.Code != http.StatusCreated {
		t.Fatalf("TrollStore upload failed: %d %s", trollRec.Code, trollRec.Body.String())
	}
	var troll model.ReleaseResponse
	_ = json.Unmarshal(trollRec.Body.Bytes(), &troll)
	if !strings.HasPrefix(troll.URLs.InstallURL, "apple-magnifier://install?url=") {
		t.Fatalf("unexpected TrollStore install URL: %s", troll.URLs.InstallURL)
	}
	trLanding := httptest.NewRecorder()
	srv.ServeHTTP(trLanding, httptest.NewRequest(http.MethodGet, "/r/"+troll.Token, nil))
	if trLanding.Code != http.StatusOK || !strings.Contains(trLanding.Body.String(), "apple-magnifier://install?url=") {
		t.Fatalf("TrollStore landing missing URL scheme link")
	}
	// HEAD request directly on .tipa URL must return 200 (required by TrollStore downloader).
	headRec := httptest.NewRecorder()
	srv.ServeHTTP(headRec, httptest.NewRequest(http.MethodHead, "/d/"+troll.Token+"/"+troll.FileName, nil))
	if headRec.Code != http.StatusOK {
		t.Fatalf("TrollStore HEAD failed: %d", headRec.Code)
	}

	// 3. Android APK
	apkBytes := makeZipBytes(t, map[string][]byte{
		"AndroidManifest.xml": []byte("placeholder-manifest"),
		"META-INF/CERT.RSA":   []byte("sig"),
	})
	apkRec := multipartUpload(t, srv, "admin-secret-token-0123456789", map[string]string{
		"app": "my-android", "kind": "android", "version": "3.0.1", "build_number": "301", "bundle_id": "com.example.android",
	}, "app-release.apk", apkBytes)
	if apkRec.Code != http.StatusCreated {
		t.Fatalf("Android upload failed: %d %s", apkRec.Code, apkRec.Body.String())
	}
	var andRel model.ReleaseResponse
	_ = json.Unmarshal(apkRec.Body.Bytes(), &andRel)
	andDown := httptest.NewRecorder()
	srv.ServeHTTP(andDown, httptest.NewRequest(http.MethodGet, "/d/"+andRel.Token+"/"+andRel.FileName, nil))
	if andDown.Code != http.StatusOK || andDown.Header().Get("Content-Type") != "application/vnd.android.package-archive" {
		t.Fatalf("Android APK download failed: %d ct=%s", andDown.Code, andDown.Header().Get("Content-Type"))
	}

	// 4. iOS TestFlight
	tfReq := httptest.NewRequest(http.MethodPost, "/api/v1/releases", strings.NewReader(`{
		"app":"my-ios","app_name":"TestIOS","kind":"ios-testflight","version":"1.5.0","build_number":"106",
		"external_url":"https://testflight.apple.com/join/XyZ98765"
	}`))
	tfReq.Header.Set("Content-Type", "application/json")
	tfReq.Header.Set("Authorization", "Bearer admin-secret-token-0123456789")
	tfRec := httptest.NewRecorder()
	srv.ServeHTTP(tfRec, tfReq)
	if tfRec.Code != http.StatusCreated {
		t.Fatalf("TestFlight create failed: %d %s", tfRec.Code, tfRec.Body.String())
	}
	var tfRel model.ReleaseResponse
	_ = json.Unmarshal(tfRec.Body.Bytes(), &tfRel)
	tfLanding := httptest.NewRecorder()
	srv.ServeHTTP(tfLanding, httptest.NewRequest(http.MethodGet, "/r/"+tfRel.Token, nil))
	if tfLanding.Code != http.StatusOK || !strings.Contains(tfLanding.Body.String(), "https://testflight.apple.com/join/XyZ98765") {
		t.Fatalf("TestFlight landing missing link")
	}

	// Revoke AdHoc release -> immediately 410 Gone
	delReq := httptest.NewRequest(http.MethodDelete, "/api/v1/releases/"+adhoc.Token, nil)
	delReq.Header.Set("Authorization", "Bearer admin-secret-token-0123456789")
	delRec := httptest.NewRecorder()
	srv.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusOK {
		t.Fatalf("revoke failed: %d", delRec.Code)
	}
	afterDel := httptest.NewRecorder()
	srv.ServeHTTP(afterDel, httptest.NewRequest(http.MethodGet, "/m/"+adhoc.Token+"/manifest.plist", nil))
	if afterDel.Code != http.StatusGone {
		t.Fatalf("expected 410 after revoke, got %d", afterDel.Code)
	}

	// Wait briefly for async Bark notifications
	deadline := time.Now().Add(2 * time.Second)
	for barkCalls.Load() < 4 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if barkCalls.Load() < 4 {
		t.Fatalf("expected 4 Bark notifications, got %d", barkCalls.Load())
	}
}

func TestAdminSessionAndStorageQuota(t *testing.T) {
	srv, _ := newTestServer(t, func(c *Config) {
		c.MaxStorageBytes = 512 // tiny quota to trigger 507
	})

	// Quota exceeded check
	bigZip := makeZipBytes(t, map[string][]byte{
		"index.html": bytes.Repeat([]byte("X"), 1024),
	})
	rec := multipartUpload(t, srv, "admin-secret-token-0123456789", map[string]string{
		"app": "quota-test", "kind": "web",
	}, "site.zip", bigZip)
	if rec.Code != http.StatusInsufficientStorage {
		t.Fatalf("expected 507 Insufficient Storage, got %d: %s", rec.Code, rec.Body.String())
	}

	// Admin UI login flow
	loginForm := url.Values{"token": {"admin-secret-token-0123456789"}}
	loginReq := httptest.NewRequest(http.MethodPost, "/admin/login", strings.NewReader(loginForm.Encode()))
	loginReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	loginRec := httptest.NewRecorder()
	srv.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 on admin login, got %d", loginRec.Code)
	}
	cookies := loginRec.Result().Cookies()
	if len(cookies) == 0 || cookies[0].Name != "droplane_admin" || !cookies[0].HttpOnly {
		t.Fatalf("expected HttpOnly droplane_admin cookie, got %+v", cookies)
	}

	dashReq := httptest.NewRequest(http.MethodGet, "/admin", nil)
	dashReq.AddCookie(cookies[0])
	dashRec := httptest.NewRecorder()
	srv.ServeHTTP(dashRec, dashReq)
	if dashRec.Code != http.StatusOK || !strings.Contains(dashRec.Body.String(), "有效发布") {
		t.Fatalf("expected authenticated admin dashboard, got %d", dashRec.Code)
	}
	if dashRec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("expected X-Frame-Options=DENY on /admin, got %q", dashRec.Header().Get("X-Frame-Options"))
	}

	// Config validation rejects overlapping BaseURL and PreviewDomain hosts.
	badCfg := Config{
		BaseURL:       "https://p.example.com",
		PreviewDomain: "p.example.com",
		DataDir:       t.TempDir(),
		AdminToken:    "admin-secret-token-0123456789",
	}
	if err := badCfg.Validate(); err == nil {
		t.Fatal("expected Config.Validate to reject overlapping BaseURL and PreviewDomain")
	}
}

func TestMultiPlatformReleaseGroupAndOSRouting(t *testing.T) {
	srv, _ := newTestServer(t, nil)

	// Upload Web + Android + iOS Ad-Hoc + iOS TrollStore silently
	siteZip := makeZipBytes(t, map[string][]byte{"index.html": []byte("<h1>Web</h1>")})
	wRec := multipartUpload(t, srv, "upload-only-token-0123456789", map[string]string{
		"app": "omni", "kind": "web", "silent": "true",
	}, "site.zip", siteZip)
	if wRec.Code != http.StatusCreated {
		t.Fatalf("web upload failed: %d %s", wRec.Code, wRec.Body.String())
	}
	var wRel model.ReleaseResponse
	_ = json.Unmarshal(wRec.Body.Bytes(), &wRel)

	adhocRec := multipartUpload(t, srv, "upload-only-token-0123456789", map[string]string{
		"app": "omni", "kind": "ios-adhoc", "silent": "true",
	}, "Omni.ipa", makeSyntheticIPA(t, true))
	if adhocRec.Code != http.StatusCreated {
		t.Fatalf("adhoc upload failed: %d %s", adhocRec.Code, adhocRec.Body.String())
	}
	var adhocRel model.ReleaseResponse
	_ = json.Unmarshal(adhocRec.Body.Bytes(), &adhocRel)

	trollRec := multipartUpload(t, srv, "upload-only-token-0123456789", map[string]string{
		"app": "omni", "kind": "ios-trollstore", "silent": "true",
	}, "Omni.tipa", makeSyntheticIPA(t, false))
	if trollRec.Code != http.StatusCreated {
		t.Fatalf("troll upload failed: %d %s", trollRec.Code, trollRec.Body.String())
	}
	var trollRel model.ReleaseResponse
	_ = json.Unmarshal(trollRec.Body.Bytes(), &trollRel)

	// Create unified group using upload-only token (least privilege supported)
	grpPayload, _ := json.Marshal(map[string]any{
		"app":     "omni",
		"app_name": "OmniApp",
		"version": "2.0.0",
		"notes":   "All platforms",
		"tokens":  []string{adhocRel.Token, trollRel.Token, wRel.Token},
	})
	gReq := httptest.NewRequest(http.MethodPost, "/api/v1/groups", bytes.NewReader(grpPayload))
	gReq.Header.Set("Content-Type", "application/json")
	gReq.Header.Set("Authorization", "Bearer upload-only-token-0123456789")
	gRec := httptest.NewRecorder()
	srv.ServeHTTP(gRec, gReq)
	if gRec.Code != http.StatusCreated {
		t.Fatalf("create group failed: %d %s", gRec.Code, gRec.Body.String())
	}
	var grp model.ReleaseGroupResponse
	if err := json.Unmarshal(gRec.Body.Bytes(), &grp); err != nil {
		t.Fatal(err)
	}
	if len(grp.Releases) != 3 || !strings.HasSuffix(grp.URLs.GroupURL, "/g/"+grp.Token) {
		t.Fatalf("unexpected group response: %+v", grp)
	}

	// Group landing page contains all variants, OS routing script, and unescaped custom URL schemes
	pageRec := httptest.NewRecorder()
	srv.ServeHTTP(pageRec, httptest.NewRequest(http.MethodGet, "/g/"+grp.Token, nil))
	if pageRec.Code != http.StatusOK {
		t.Fatalf("group landing failed: %d", pageRec.Code)
	}
	body := pageRec.Body.String()
	for _, want := range []string{"OmniApp", "itms-services://", "apple-magnifier://install?url=", "万能分流二维码", "iOS 相机直装码", "trollEligible"} {
		if !strings.Contains(body, want) {
			t.Fatalf("group landing missing %q", want)
		}
	}
	if strings.Contains(body, "ZgotmplZ") {
		t.Fatal("group landing contains escaped ZgotmplZ URL")
	}

	// Group QR PNG and SVG
	qgRec := httptest.NewRecorder()
	srv.ServeHTTP(qgRec, httptest.NewRequest(http.MethodGet, "/qg/"+grp.Token+".png", nil))
	if qgRec.Code != http.StatusOK || qgRec.Header().Get("Content-Type") != "image/png" {
		t.Fatalf("group QR PNG failed: %d", qgRec.Code)
	}

	// Single release landing page discovers sibling platforms and links back to parent group
	trollPage := httptest.NewRecorder()
	srv.ServeHTTP(trollPage, httptest.NewRequest(http.MethodGet, "/r/"+trollRel.Token, nil))
	if trollPage.Code != http.StatusOK || !strings.Contains(trollPage.Body.String(), "/g/"+grp.Token) || !strings.Contains(trollPage.Body.String(), "iOS Ad-Hoc") {
		t.Fatalf("single release page missing sibling/group navigation")
	}

	// Revoke group with revoke_releases=1 -> group & children return 410 Gone
	delReq := httptest.NewRequest(http.MethodDelete, "/api/v1/groups/"+grp.Token+"?revoke_releases=1", nil)
	delReq.Header.Set("Authorization", "Bearer admin-secret-token-0123456789")
	delRec := httptest.NewRecorder()
	srv.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusOK {
		t.Fatalf("delete group failed: %d %s", delRec.Code, delRec.Body.String())
	}
	afterGrp := httptest.NewRecorder()
	srv.ServeHTTP(afterGrp, httptest.NewRequest(http.MethodGet, "/g/"+grp.Token, nil))
	if afterGrp.Code != http.StatusGone {
		t.Fatalf("expected 410 Gone for revoked group, got %d", afterGrp.Code)
	}
	afterChild := httptest.NewRecorder()
	srv.ServeHTTP(afterChild, httptest.NewRequest(http.MethodGet, "/r/"+adhocRel.Token, nil))
	if afterChild.Code != http.StatusGone {
		t.Fatalf("expected 410 Gone for revoked child release, got %d", afterChild.Code)
	}
}

func TestAdminConsoleInventoryAndCleanupFlows(t *testing.T) {
	srv, _ := newTestServer(t, func(c *Config) {
		c.Version = "0.2.0-test"
		c.Commit = "abcdef123456"
	})

	uploadWeb := func(app, version, notes string) model.ReleaseResponse {
		t.Helper()
		z := makeZipBytes(t, map[string][]byte{"index.html": []byte("<h1>" + app + " " + version + "</h1>")})
		rec := multipartUpload(t, srv, "admin-secret-token-0123456789", map[string]string{
			"app": app, "kind": "web", "version": version, "notes": notes, "silent": "true",
		}, "dist.zip", z)
		if rec.Code != http.StatusCreated {
			t.Fatalf("upload %s/%s failed: %d %s", app, version, rec.Code, rec.Body.String())
		}
		var out model.ReleaseResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	a1 := uploadWeb("alpha", "1.0.0", "first build")
	a2 := uploadWeb("alpha", "1.1.0", "v2-special-keyword")
	a3 := uploadWeb("alpha", "1.2.0", "latest web")

	apkBytes := makeZipBytes(t, map[string][]byte{
		"AndroidManifest.xml": []byte("manifest"),
		"META-INF/CERT.RSA":   []byte("sig"),
	})
	apkRec := multipartUpload(t, srv, "admin-secret-token-0123456789", map[string]string{
		"app": "alpha", "kind": "android", "version": "1.2.0", "silent": "true",
	}, "alpha.apk", apkBytes)
	if apkRec.Code != http.StatusCreated {
		t.Fatalf("apk upload failed: %d %s", apkRec.Code, apkRec.Body.String())
	}
	var aAnd model.ReleaseResponse
	_ = json.Unmarshal(apkRec.Body.Bytes(), &aAnd)

	b1 := uploadWeb("beta", "0.1.0", "beta one")
	b2 := uploadWeb("beta", "0.2.0", "beta two")

	// Create a release group for alpha's latest web + android
	grpPayload, _ := json.Marshal(map[string]any{
		"app": "alpha", "app_name": "Alpha Suite", "version": "1.2.0",
		"tokens": []string{a3.Token, aAnd.Token}, "silent": true,
	})
	gReq := httptest.NewRequest(http.MethodPost, "/api/v1/groups", bytes.NewReader(grpPayload))
	gReq.Header.Set("Content-Type", "application/json")
	gReq.Header.Set("Authorization", "Bearer admin-secret-token-0123456789")
	gRec := httptest.NewRecorder()
	srv.ServeHTTP(gRec, gReq)
	if gRec.Code != http.StatusCreated {
		t.Fatalf("group create failed: %d %s", gRec.Code, gRec.Body.String())
	}
	var grp model.ReleaseGroupResponse
	_ = json.Unmarshal(gRec.Body.Bytes(), &grp)

	// Plant an orphan artifact directory to verify storage inspection & GC.
	orphanDir := filepath.Join(srv.cfg.DataDir, "artifacts", "orphan00000000000000000000")
	if err := os.MkdirAll(orphanDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(orphanDir, "stale.bin"), bytes.Repeat([]byte("Z"), 2048), 0o640); err != nil {
		t.Fatal(err)
	}

	// Unauthenticated admin POST mutations must return 401.
	for _, path := range []string{"/admin/revoke-batch", "/admin/prune", "/admin/purge-closed"} {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, nil))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 on unauthenticated POST %s, got %d", path, rec.Code)
		}
	}

	// Upload-only token cannot call admin prune/purge APIs.
	for _, path := range []string{"/api/v1/prune", "/api/v1/purge-closed"} {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"keep":1}`))
		req.Header.Set("Authorization", "Bearer upload-only-token-0123456789")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for upload-only token on %s, got %d", path, rec.Code)
		}
	}

	// Admin login
	loginForm := url.Values{"token": {"admin-secret-token-0123456789"}}
	loginReq := httptest.NewRequest(http.MethodPost, "/admin/login", strings.NewReader(loginForm.Encode()))
	loginReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	loginRec := httptest.NewRecorder()
	srv.ServeHTTP(loginRec, loginReq)
	adminCookie := loginRec.Result().Cookies()[0]

	// Dashboard shows app overview, version, storage metrics, groups, and batch controls.
	dashReq := httptest.NewRequest(http.MethodGet, "/admin", nil)
	dashReq.AddCookie(adminCookie)
	dashRec := httptest.NewRecorder()
	srv.ServeHTTP(dashRec, dashReq)
	body := dashRec.Body.String()
	for _, want := range []string{"已部署应用概览", "旧产物清理与存储维护", "0.2.0-test", "alpha", "beta", "Alpha Suite", "批量撤销并删除"} {
		if !strings.Contains(body, want) {
			t.Fatalf("admin dashboard missing %q", want)
		}
	}

	// Keyword search filters releases cleanly
	searchReq := httptest.NewRequest(http.MethodGet, "/admin?q=v2-special-keyword", nil)
	searchReq.AddCookie(adminCookie)
	searchRec := httptest.NewRecorder()
	srv.ServeHTTP(searchRec, searchReq)
	if !strings.Contains(searchRec.Body.String(), a2.Token[:10]) || strings.Contains(searchRec.Body.String(), b1.Token[:10]) {
		t.Fatalf("keyword search failed to narrow releases")
	}

	// Per-app Prune (alpha, keep=1) -> revokes a1 & a2, keeps a3 (web) and aAnd (android), keeps beta untouched.
	pruneForm := url.Values{"app": {"alpha"}, "keep": {"1"}}
	pruneReq := httptest.NewRequest(http.MethodPost, "/admin/prune", strings.NewReader(pruneForm.Encode()))
	pruneReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	pruneReq.AddCookie(adminCookie)
	pruneRec := httptest.NewRecorder()
	srv.ServeHTTP(pruneRec, pruneReq)
	if pruneRec.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 on /admin/prune, got %d", pruneRec.Code)
	}
	if _, err := os.Stat(srv.artifactDir(a1.Token)); !os.IsNotExist(err) {
		t.Fatal("expected pruned release a1 files deleted")
	}
	if _, err := os.Stat(srv.artifactDir(a2.Token)); !os.IsNotExist(err) {
		t.Fatal("expected pruned release a2 files deleted")
	}
	if _, err := os.Stat(srv.artifactDir(a3.Token)); err != nil {
		t.Fatalf("expected newest alpha web a3 preserved, err=%v", err)
	}
	if _, err := os.Stat(srv.artifactDir(aAnd.Token)); err != nil {
		t.Fatalf("expected newest alpha android preserved, err=%v", err)
	}

	// Batch revoke beta releases
	batchForm := url.Values{"tokens": {b1.Token, b2.Token}}
	batchReq := httptest.NewRequest(http.MethodPost, "/admin/revoke-batch", strings.NewReader(batchForm.Encode()))
	batchReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	batchReq.AddCookie(adminCookie)
	batchRec := httptest.NewRecorder()
	srv.ServeHTTP(batchRec, batchReq)
	if batchRec.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 on /admin/revoke-batch, got %d", batchRec.Code)
	}
	if _, err := os.Stat(srv.artifactDir(b1.Token)); !os.IsNotExist(err) {
		t.Fatal("expected batch revoked b1 deleted")
	}
	if _, err := os.Stat(srv.artifactDir(b2.Token)); !os.IsNotExist(err) {
		t.Fatal("expected batch revoked b2 deleted")
	}

	// Admin group cascade revoke (revoke_releases=1) removes group and its active children a3 & aAnd.
	grpRevForm := url.Values{"revoke_releases": {"1"}}
	grpRevReq := httptest.NewRequest(http.MethodPost, "/admin/groups/revoke/"+grp.Token, strings.NewReader(grpRevForm.Encode()))
	grpRevReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	grpRevReq.AddCookie(adminCookie)
	grpRevRec := httptest.NewRecorder()
	srv.ServeHTTP(grpRevRec, grpRevReq)
	if grpRevRec.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 on group cascade revoke, got %d", grpRevRec.Code)
	}
	if _, err := os.Stat(srv.artifactDir(a3.Token)); !os.IsNotExist(err) {
		t.Fatal("expected child a3 deleted on group cascade revoke")
	}

	// Verify enhanced GET /api/v1/stats reports orphan dir before purge
	statsReq := httptest.NewRequest(http.MethodGet, "/api/v1/stats", nil)
	statsReq.Header.Set("Authorization", "Bearer admin-secret-token-0123456789")
	statsRec := httptest.NewRecorder()
	srv.ServeHTTP(statsRec, statsReq)
	if statsRec.Code != http.StatusOK || !strings.Contains(statsRec.Body.String(), `"reclaimable_dirs":1`) {
		t.Fatalf("expected stats to report 1 reclaimable orphan dir, got %d %s", statsRec.Code, statsRec.Body.String())
	}

	// Admin purge-closed removes orphan directory and all closed DB rows (releases + groups).
	purgeReq := httptest.NewRequest(http.MethodPost, "/admin/purge-closed", nil)
	purgeReq.AddCookie(adminCookie)
	purgeRec := httptest.NewRecorder()
	srv.ServeHTTP(purgeRec, purgeReq)
	if purgeRec.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 on /admin/purge-closed, got %d", purgeRec.Code)
	}
	if _, err := os.Stat(orphanDir); !os.IsNotExist(err) {
		t.Fatal("expected orphan directory deleted by purge-closed")
	}
	finalStats, err := srv.store.Stats(t.Context(), srv.now())
	if err != nil || finalStats.TotalReleases != 0 || finalStats.ClosedGroups != 0 || finalStats.ActiveGroups != 0 {
		t.Fatalf("expected empty DB after purge-closed, got %+v (err=%v)", finalStats, err)
	}

	// Also verify Admin REST API prune & purge-closed endpoints directly.
	c1 := uploadWeb("gamma", "1.0", "old")
	_ = uploadWeb("gamma", "2.0", "new")
	apiPrune := httptest.NewRequest(http.MethodPost, "/api/v1/prune", strings.NewReader(`{"app":"gamma","keep":1}`))
	apiPrune.Header.Set("Authorization", "Bearer admin-secret-token-0123456789")
	apiPruneRec := httptest.NewRecorder()
	srv.ServeHTTP(apiPruneRec, apiPrune)
	if apiPruneRec.Code != http.StatusOK || !strings.Contains(apiPruneRec.Body.String(), `"revoked":1`) {
		t.Fatalf("unexpected /api/v1/prune response: %d %s", apiPruneRec.Code, apiPruneRec.Body.String())
	}
	if _, err := os.Stat(srv.artifactDir(c1.Token)); !os.IsNotExist(err) {
		t.Fatal("expected /api/v1/prune to delete c1 dir")
	}

	apiPurge := httptest.NewRequest(http.MethodPost, "/api/v1/purge-closed", nil)
	apiPurge.Header.Set("Authorization", "Bearer admin-secret-token-0123456789")
	apiPurgeRec := httptest.NewRecorder()
	srv.ServeHTTP(apiPurgeRec, apiPurge)
	if apiPurgeRec.Code != http.StatusOK || !strings.Contains(apiPurgeRec.Body.String(), `"deleted_releases":1`) {
		t.Fatalf("unexpected /api/v1/purge-closed response: %d %s", apiPurgeRec.Code, apiPurgeRec.Body.String())
	}
}

var _ = io.Discard
var _ = filepath.Join
