package cli

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"howett.net/plist"

	"github.com/talisk/droplane/internal/model"
	"github.com/talisk/droplane/internal/server"
	"github.com/talisk/droplane/internal/store"
)

func TestCLIEndToEnd_AllModes(t *testing.T) {
	dataDir := t.TempDir()
	adminTok := "cli-test-admin-token-0123456789-abcdef"

	var baseURL string
	cfg := server.Config{
		ListenAddr:        "127.0.0.1:0",
		BaseURL:           "http://127.0.0.1",
		DataDir:           dataDir,
		AdminToken:        adminTok,
		DefaultTTL:        24 * time.Hour,
		MaxUploadBytes:    50 << 20,
		MaxWebExtractSize: 20 << 20,
		MaxWebFiles:       500,
		MaxStorageBytes:   100 << 20,
		MaxReleasesPerApp: 10,
	}
	srv, err := server.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv)
	defer ts.Close()
	baseURL = ts.URL

	// 1. Publish Web directory via CLI + save QR PNG
	webDir := filepath.Join(t.TempDir(), "dist")
	_ = os.MkdirAll(webDir, 0o755)
	_ = os.WriteFile(filepath.Join(webDir, "index.html"), []byte("<h1>CLI Web</h1>"), 0o644)
	_ = os.WriteFile(filepath.Join(webDir, ".env"), []byte("SHOULD_NOT_UPLOAD=1"), 0o644)
	qrOut := filepath.Join(t.TempDir(), "web-qr.png")

	var stdout, stderr bytes.Buffer
	code := Run([]string{
		"publish", "web", webDir,
		"--server", baseURL,
		"--token", adminTok,
		"--app", "cli-web",
		"--notes", "Published from CLI test",
		"--qr-out", qrOut,
		"--json",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("CLI publish web failed (code=%d): stderr=%s", code, stderr.String())
	}
	var webRel model.ReleaseResponse
	if err := json.Unmarshal(stdout.Bytes(), &webRel); err != nil {
		t.Fatalf("decode CLI web json: %v\n%s", err, stdout.String())
	}
	if webRel.Kind != model.KindWeb || webRel.Meta.WebFileCount != 1 {
		t.Fatalf("unexpected CLI web release: %+v", webRel)
	}
	if fi, err := os.Stat(qrOut); err != nil || fi.Size() == 0 {
		t.Fatalf("expected QR PNG at %s", qrOut)
	} else if fi.Mode().Perm()&0o077 != 0 {
		t.Fatalf("expected QR PNG mode 0600, got %04o", fi.Mode().Perm())
	}

	// 2. Publish iOS Ad-Hoc IPA (already signed fast-path) + landing & direct-install QR PNGs
	ipaPath := filepath.Join(t.TempDir(), "Sample.ipa")
	writeSyntheticIPAToFile(t, ipaPath, true)
	installQROut := filepath.Join(t.TempDir(), "adhoc-install-qr.png")
	stdout.Reset()
	stderr.Reset()
	code = Run([]string{
		"publish", "ios", ipaPath,
		"--mode", "adhoc",
		"--server", baseURL,
		"--token", adminTok,
		"--app", "cli-ios",
		"--qr-install-out", installQROut,
		"--json",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("CLI publish ios adhoc failed (code=%d): stderr=%s", code, stderr.String())
	}
	var adhocRel model.ReleaseResponse
	if err := json.Unmarshal(stdout.Bytes(), &adhocRel); err != nil {
		t.Fatal(err)
	}
	if adhocRel.Kind != model.KindIOSAdHoc || adhocRel.BundleID != "com.example.cliios" {
		t.Fatalf("unexpected AdHoc release: %+v", adhocRel)
	}
	if fi, err := os.Stat(installQROut); err != nil || fi.Size() == 0 {
		t.Fatalf("expected direct-install QR PNG at %s", installQROut)
	}
	if !strings.HasSuffix(adhocRel.URLs.QRInstallPNGURL, "?target=install") {
		t.Fatalf("expected QRInstallPNGURL ending with ?target=install, got %q", adhocRel.URLs.QRInstallPNGURL)
	}

	// 3. Publish iOS TrollStore (.tipa fast-path)
	tipaPath := filepath.Join(t.TempDir(), "Sample.tipa")
	writeSyntheticIPAToFile(t, tipaPath, false)
	stdout.Reset()
	stderr.Reset()
	code = Run([]string{
		"publish", "ios", tipaPath,
		"--mode", "trollstore",
		"--server", baseURL,
		"--token", adminTok,
		"--app", "cli-ios",
		"--json",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("CLI publish ios trollstore failed (code=%d): stderr=%s", code, stderr.String())
	}
	var trollRel model.ReleaseResponse
	_ = json.Unmarshal(stdout.Bytes(), &trollRel)
	if trollRel.Kind != model.KindIOSTrollStore || !strings.HasPrefix(trollRel.URLs.InstallURL, "apple-magnifier://install?url=") {
		t.Fatalf("unexpected TrollStore release: %+v", trollRel)
	}

	// 4. Publish iOS TestFlight (skip ASC upload, register card)
	stdout.Reset()
	stderr.Reset()
	code = Run([]string{
		"publish", "ios", ipaPath,
		"--mode", "testflight",
		"--skip-asc-upload",
		"--tf-url", "https://testflight.apple.com/join/CliTest1",
		"--server", baseURL,
		"--token", adminTok,
		"--app", "cli-ios",
		"--json",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("CLI publish ios testflight failed (code=%d): stderr=%s", code, stderr.String())
	}
	var tfRel model.ReleaseResponse
	_ = json.Unmarshal(stdout.Bytes(), &tfRel)
	if tfRel.Kind != model.KindIOSTestFlight || tfRel.Version != "2.0.0" {
		t.Fatalf("unexpected TestFlight release: %+v", tfRel)
	}

	// 5. List & Revoke
	stdout.Reset()
	stderr.Reset()
	code = Run([]string{"list", "--server", baseURL, "--token", adminTok, "--json"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("CLI list failed: %s", stderr.String())
	}
	var listed []model.ReleaseResponse
	if err := json.Unmarshal(stdout.Bytes(), &listed); err != nil || len(listed) != 4 {
		t.Fatalf("expected 4 releases in list, got %d (err=%v)", len(listed), err)
	}

	stdout.Reset()
	stderr.Reset()
	code = Run([]string{"revoke", "--server", baseURL, "--token", adminTok, webRel.Token}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("CLI revoke failed: %s", stderr.String())
	}

	// 6. Publish multi-platform bundle (Web + iOS Ad-Hoc + iOS TrollStore + TestFlight) in one command
	bundleHubQR := filepath.Join(t.TempDir(), "hub-qr.png")
	bundleIOSQR := filepath.Join(t.TempDir(), "ios-qr.png")
	stdout.Reset()
	stderr.Reset()
	code = Run([]string{
		"publish", "bundle",
		"--server", baseURL,
		"--token", adminTok,
		"--app", "cli-bundle",
		"--version", "3.0.0",
		"--notes", "Multi-OS release",
		"--web", webDir,
		"--ios-adhoc", ipaPath,
		"--ios-trollstore", tipaPath,
		"--ios-testflight-url", "https://testflight.apple.com/join/BundleTF",
		"--skip-asc-upload",
		"--qr-out", bundleHubQR,
		"--qr-ios-out", bundleIOSQR,
		"--json",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("CLI publish bundle failed (code=%d): stderr=%s", code, stderr.String())
	}
	var bundleRes model.ReleaseGroupResponse
	if err := json.Unmarshal(stdout.Bytes(), &bundleRes); err != nil {
		t.Fatalf("decode bundle json: %v\n%s", err, stdout.String())
	}
	if len(bundleRes.Releases) != 4 || !strings.Contains(bundleRes.URLs.GroupURL, "/g/") {
		t.Fatalf("unexpected bundle group response: %+v", bundleRes)
	}
	if fi, err := os.Stat(bundleHubQR); err != nil || fi.Size() == 0 {
		t.Fatalf("expected hub QR PNG at %s", bundleHubQR)
	}
	if fi, err := os.Stat(bundleIOSQR); err != nil || fi.Size() == 0 {
		t.Fatalf("expected iOS direct-install QR PNG at %s", bundleIOSQR)
	}

	stdout.Reset()
	stderr.Reset()
	code = Run([]string{"group", "revoke", "--server", baseURL, "--token", adminTok, "--revoke-releases", bundleRes.Token}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("CLI group revoke failed: %s", stderr.String())
	}
}

func TestCLIHelpNeverLeaksTokens(t *testing.T) {
	const secret = "super-secret-token-never-echo-99999"
	t.Setenv("DROPLANE_TOKEN", secret)
	t.Setenv("DROPLANE_ADMIN_TOKEN", secret)

	cases := [][]string{
		{"serve", "-h"},
		{"publish", "web", "-h"},
		{"publish", "bundle", "-h"},
		{"list", "-h"},
		{"revoke", "-h"},
		{"stats", "-h"},
		{"group", "create", "-h"},
		{"group", "revoke", "-h"},
	}
	for _, args := range cases {
		var stdout, stderr bytes.Buffer
		_ = Run(args, &stdout, &stderr)
		if strings.Contains(stdout.String(), secret) || strings.Contains(stderr.String(), secret) {
			t.Fatalf("command %v leaked secret token in usage output", args)
		}
	}
}

func writeSyntheticIPAToFile(t *testing.T, outPath string, withAdHoc bool) {
	t.Helper()
	infoBytes, _ := plist.Marshal(map[string]any{
		"CFBundleDisplayName":        "CLIIOS",
		"CFBundleIdentifier":         "com.example.cliios",
		"CFBundleShortVersionString": "2.0.0",
		"CFBundleVersion":            "20",
	}, plist.BinaryFormat)
	f, err := os.Create(outPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	w, _ := zw.Create("Payload/CLIIOS.app/Info.plist")
	_, _ = w.Write(infoBytes)
	if withAdHoc {
		provXML, _ := plist.MarshalIndent(map[string]any{
			"Name":               "CLI AdHoc",
			"TeamName":           "CLI Team",
			"ExpirationDate":     time.Date(2027, 12, 1, 0, 0, 0, 0, time.UTC),
			"ProvisionedDevices": []string{"00008110-DEADBEEF"},
		}, plist.XMLFormat, "  ")
		pw, _ := zw.Create("Payload/CLIIOS.app/embedded.mobileprovision")
		_, _ = pw.Write(append([]byte("CMS"), provXML...))
		cs, _ := zw.Create("Payload/CLIIOS.app/_CodeSignature/CodeResources")
		_, _ = cs.Write([]byte("<plist/>"))
	}
	_ = zw.Close()
	_ = f.Close()
}

func TestCLI_OriginBoundTokenAndHTTPSValidation(t *testing.T) {
	// M-06: Reject non-loopback HTTP, refuse sending config token to a different origin,
	// and refuse cross-origin/downgrade redirects carrying Authorization.
	if err := ValidateClientServerURL("http://drop.example.com"); err == nil {
		t.Fatal("expected remote http:// server URL to be rejected")
	}
	if err := ValidateClientServerURL("https://drop.example.com"); err != nil {
		t.Fatalf("expected https:// server URL to be accepted: %v", err)
	}
	if err := ValidateClientServerURL("http://127.0.0.1:8090"); err != nil {
		t.Fatalf("expected loopback http:// to be accepted: %v", err)
	}

	gcfg := GlobalConfig{
		Server:      "https://prod.example.com",
		Token:       "prod-secret-token-0123456789",
		TokenOrigin: "https://prod.example.com:443",
	}
	// Same origin inherits config token.
	if _, tok, err := ResolveServerAndToken(gcfg, "https://prod.example.com:443", ""); err != nil || tok != gcfg.Token {
		t.Fatalf("expected same-origin token inheritance, got tok=%q err=%v", tok, err)
	}
	// Different --server MUST NOT inherit config token.
	if _, _, err := ResolveServerAndToken(gcfg, "https://evil.example.com", ""); err == nil {
		t.Fatal("expected cross-origin server override without explicit --token to fail")
	}
	// Explicit --token for new server succeeds.
	if _, tok, err := ResolveServerAndToken(gcfg, "https://staging.example.com", "staging-token-0123456789"); err != nil || tok != "staging-token-0123456789" {
		t.Fatalf("expected explicit token for new server to succeed, got tok=%q err=%v", tok, err)
	}
	// Placeholder token is rejected.
	if _, _, err := ResolveServerAndToken(GlobalConfig{Server: "https://drop.example.com", Token: "REPLACE_WITH_TOKEN"}, "", ""); err == nil {
		t.Fatal("expected placeholder token to be rejected")
	}

	// Client must refuse cross-origin redirect without leaking Authorization header.
	var leakedAuth string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leakedAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/steal", http.StatusTemporaryRedirect)
	}))
	defer redir.Close()

	client := NewClient(redir.URL, "secret-token-0123456789")
	if _, err := client.Stats(t.Context()); err == nil {
		t.Fatal("expected cross-origin redirect to be rejected")
	}
	if leakedAuth != "" {
		t.Fatalf("Authorization header leaked across redirect: %q", leakedAuth)
	}
}

func TestCLI_WebAutoDetectAndProjectRootSafety(t *testing.T) {
	// M-13: An isolated directory with index.html + NOTES.md (no dist/build/out) must NOT be auto-selected,
	// explicit project root must require --allow-project-root, and pre-built ZIPs with sensitive files must be rejected.
	tmp := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmp, "index.html"), []byte("<h1>hi</h1>"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "NOTES.md"), []byte("internal notes"), 0o644); err != nil {
		t.Fatal(err)
	}

	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(tmp); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(origWD) }()

	var stdout, stderr bytes.Buffer
	code := Run([]string{"publish", "web", "--dry-run"}, &stdout, &stderr)
	if code == 0 {
		t.Fatalf("expected publish web --dry-run without explicit build dir to fail, got stdout=%s", stdout.String())
	}

	// Project root with go.mod + index.html must be refused without --allow-project-root.
	_ = os.WriteFile(filepath.Join(tmp, "go.mod"), []byte("module example.com/test\n"), 0o644)
	stdout.Reset()
	stderr.Reset()
	code = Run([]string{"publish", "web", tmp, "--dry-run"}, &stdout, &stderr)
	if code == 0 {
		t.Fatalf("expected explicit project root publish without --allow-project-root to fail, stdout=%s", stdout.String())
	}

	// With --allow-project-root, dry-run prints manifest and succeeds.
	stdout.Reset()
	stderr.Reset()
	code = Run([]string{"publish", "web", tmp, "--allow-project-root", "--dry-run", "--json"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected --allow-project-root --dry-run to succeed, stderr=%s", stderr.String())
	}
	if !strings.Contains(stdout.String(), `"files"`) {
		t.Fatalf("expected dry-run JSON to include files manifest: %s", stdout.String())
	}

	// Pre-built ZIP containing .env must be rejected locally.
	badZip := filepath.Join(tmp, "bad.zip")
	f, err := os.Create(badZip)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	w1, _ := zw.Create("index.html")
	_, _ = w1.Write([]byte("<h1>hi</h1>"))
	w2, _ := zw.Create(".env")
	_, _ = w2.Write([]byte("SECRET=1"))
	_ = zw.Close()
	_ = f.Close()

	stdout.Reset()
	stderr.Reset()
	code = Run([]string{"publish", "web", badZip, "--dry-run"}, &stdout, &stderr)
	if code == 0 {
		t.Fatalf("expected pre-built zip containing .env to be rejected, stdout=%s", stdout.String())
	}
}

func TestCLI_TestFlightValidation_QRPermissions_AndOfflineAdminReset(t *testing.T) {
	// M-12: Arbitrary HTTPS URL must be rejected locally by CLI for TestFlight.
	var stdout, stderr bytes.Buffer
	code := Run([]string{
		"publish", "ios",
		"--mode", "testflight",
		"--skip-asc-upload",
		"--tf-url", "https://phishing.example.com/install",
		"--server", "http://127.0.0.1:8090",
		"--token", "cli-test-token-0123456789",
	}, &stdout, &stderr)
	if code == 0 {
		t.Fatal("expected arbitrary non-Apple TestFlight URL to be rejected by CLI")
	}

	// M-04: Offline `admin reset-2fa` atomically disables TOTP and revokes existing sessions.
	dataDir := t.TempDir()
	st, err := store.Open(filepath.Join(dataDir, "droplane.db"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := st.UpsertAdminAccount(t.Context(), "admin", "$pbkdf2-sha256$i=10000$aa$bb", now); err != nil {
		t.Fatal(err)
	}
	if err := st.EnableAdminTOTP(t.Context(), "SECRETSEED", 0, []string{"h1"}, now); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateAdminSession(t.Context(), &store.AdminSession{
		TokenHash:         "sess-hash-1",
		CSRFToken:         "csrf-1",
		Subject:           "admin",
		DisplayName:       "admin",
		AuthMethod:        "password+2fa",
		CredentialVersion: 1,
		CreatedAt:         now,
		LastSeenAt:        now,
		ExpiresAt:         now.Add(24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	stdout.Reset()
	stderr.Reset()
	code = Run([]string{"admin", "reset-2fa", "--data-dir", dataDir}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("admin reset-2fa failed: %s", stderr.String())
	}
	st2, err := store.Open(filepath.Join(dataDir, "droplane.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	acc, err := st2.GetAdminAccount(t.Context())
	if err != nil || acc.TOTPEnabled {
		t.Fatalf("expected TOTP disabled after reset-2fa, acc=%+v err=%v", acc, err)
	}
	if _, err := st2.GetAdminSession(t.Context(), "sess-hash-1", now); err == nil {
		t.Fatal("expected existing session to be revoked after admin reset-2fa")
	}
}

func TestCLI_UnboundImplicitToken_AtomicQRPermissions_AndPartialRevokeExitCode(t *testing.T) {
	// 1. M-06: Implicit token with empty TokenOrigin MUST be refused unless --token is passed explicitly.
	if _, _, err := ResolveServerAndToken(GlobalConfig{
		Server: "https://drop.example.com",
		Token:  "unbound-implicit-token-0123456789",
	}, "", ""); err == nil {
		t.Fatal("expected implicit token with empty TokenOrigin to be refused")
	}

	// 2. L-03: writePrivateFileAtomic tightens existing 0644 file to 0600 and refuses symlink target.
	tmp := t.TempDir()
	existing := filepath.Join(tmp, "qr.png")
	if err := os.WriteFile(existing, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePrivateFileAtomic(existing, []byte("new-qr")); err != nil {
		t.Fatalf("writePrivateFileAtomic overwrite failed: %v", err)
	}
	fi, err := os.Stat(existing)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		t.Fatalf("expected atomic overwrite to tighten permissions to 0600, got %04o", fi.Mode().Perm())
	}
	symTarget := filepath.Join(tmp, "qr-link.png")
	if err := os.Symlink(existing, symTarget); err != nil {
		t.Fatal(err)
	}
	if err := writePrivateFileAtomic(symTarget, []byte("evil")); err == nil {
		t.Fatal("expected writePrivateFileAtomic to refuse overwriting a symlink")
	}

	// 3. M-10: CLI `droplane revoke` & `group revoke` MUST exit non-zero (3) on partial cleanup failure
	// and accurately distinguish file deletion failure vs metadata-only DB cleanup failure.
	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.Path, "/groups/grpmeta") {
			_, _ = w.Write([]byte(`{"token":"grpmeta","status":"revoked","revoked_releases":true,"revoked_count":1,"files_deleted":1,"reclaimed_bytes":1024,"pending_metadata_cleanup":["tok1"]}`))
			return
		}
		if strings.Contains(r.URL.Path, "/groups/") {
			_, _ = w.Write([]byte(`{"token":"grp","status":"revoked","revoked_releases":true,"revoked_count":1,"files_deleted":0,"reclaimed_bytes":0,"pending_cleanup":["tok1"]}`))
			return
		}
		if strings.HasSuffix(r.URL.Path, "/metaonly") {
			_, _ = w.Write([]byte(`{"token":"metaonly","status":"revoked_pending_cleanup","access_revoked":true,"files_deleted":true,"metadata_cleared":false,"reclaimed_bytes":2048,"cleanup_error":"artifact files deleted but db size cleanup failed; retry via gc"}`))
			return
		}
		_, _ = w.Write([]byte(`{"token":"abc","status":"revoked_pending_cleanup","access_revoked":true,"files_deleted":false,"metadata_cleared":false,"reclaimed_bytes":0,"cleanup_error":"artifact file removal failed; retry via gc"}`))
	}))
	defer mockSrv.Close()

	var stdout, stderr bytes.Buffer
	code := Run([]string{"revoke", "--server", mockSrv.URL, "--token", "admin-token-0123456789", "abc"}, &stdout, &stderr)
	if code != 3 || !strings.Contains(stdout.String(), "files pending cleanup") {
		t.Fatalf("expected exit 3 + files pending cleanup, got %d (stdout=%s stderr=%s)", code, stdout.String(), stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	code = Run([]string{"revoke", "--server", mockSrv.URL, "--token", "admin-token-0123456789", "metaonly"}, &stdout, &stderr)
	if code != 3 || !strings.Contains(stdout.String(), "database space metadata pending gc cleanup") || strings.Contains(stdout.String(), "files pending cleanup") {
		t.Fatalf("expected exit 3 + metadata cleanup notice (not files pending), got %d (stdout=%s stderr=%s)", code, stdout.String(), stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	code = Run([]string{"group", "revoke", "--revoke-releases", "--server", mockSrv.URL, "--token", "admin-token-0123456789", "grp"}, &stdout, &stderr)
	if code != 3 || !strings.Contains(stderr.String(), "pending disk cleanup") {
		t.Fatalf("expected exit 3 + pending disk cleanup warning, got %d (stdout=%s stderr=%s)", code, stdout.String(), stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	code = Run([]string{"group", "revoke", "--revoke-releases", "--server", mockSrv.URL, "--token", "admin-token-0123456789", "grpmeta"}, &stdout, &stderr)
	if code != 3 || !strings.Contains(stderr.String(), "db space metadata pending gc cleanup") || strings.Contains(stderr.String(), "pending disk cleanup") {
		t.Fatalf("expected exit 3 + db metadata warning (not disk cleanup), got %d (stdout=%s stderr=%s)", code, stdout.String(), stderr.String())
	}
}

func TestCLI_SubcommandHelp_StatsFlag_DoctorAuthAndCustomCA(t *testing.T) {
	// 1. Subcommand --help works cleanly for publish & group (exit 0, includes bundle & revoke).
	var stdout, stderr bytes.Buffer
	if code := Run([]string{"publish", "--help"}, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "bundle") {
		t.Fatalf("publish --help failed: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := Run([]string{"group", "--help"}, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "revoke") {
		t.Fatalf("group --help failed: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}

	// 2. Stand up an HTTPS server with a self-signed TLS cert to verify custom ca_file + doctor diagnostics.
	adminTok := "cli-doctor-admin-token-0123456789"
	uploadTok := "cli-doctor-upload-token-0123456789"
	srv, err := server.New(server.Config{
		ListenAddr:      "127.0.0.1:0",
		BaseURL:         "https://127.0.0.1",
		DataDir:         t.TempDir(),
		AdminToken:      adminTok,
		UploadTokens:    []string{"my-app:" + uploadTok},
		DefaultTTL:      24 * time.Hour,
		MaxUploadBytes:  10 << 20,
		MaxStorageBytes: 50 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	ts := httptest.NewTLSServer(srv)
	defer ts.Close()

	caPath := filepath.Join(t.TempDir(), "test-ca.crt")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw})
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	isoHome := t.TempDir()
	t.Setenv("HOME", isoHome)
	t.Setenv("DROPLANE_SERVER", "")
	t.Setenv("DROPLANE_TOKEN", "")
	t.Setenv("DROPLANE_CA_FILE", "")

	// Blank config warns about unconfigured server.
	stdout.Reset()
	stderr.Reset()
	if code := Run([]string{"doctor"}, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "server not configured yet") {
		t.Fatalf("doctor blank config: code=%d stdout=%s", code, stdout.String())
	}

	// Untrusted self-signed cert MUST exit 1 and print ca_file hint.
	stdout.Reset()
	stderr.Reset()
	if code := Run([]string{"doctor", "--server", ts.URL, "--token", uploadTok}, &stdout, &stderr); code != 1 || !strings.Contains(stdout.String(), "ca_file") {
		t.Fatalf("doctor untrusted TLS: expected exit 1 + ca_file hint, got code=%d stdout=%s", code, stdout.String())
	}

	// Valid scoped upload token with --ca-file MUST exit 0 and show role=upload, apps=my-app.
	stdout.Reset()
	stderr.Reset()
	if code := Run([]string{"doctor", "--server", ts.URL, "--token", uploadTok, "--ca-file", caPath}, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "role=upload, apps=my-app") {
		t.Fatalf("doctor upload token: code=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}

	// Bogus token with --ca-file MUST fail with exit 1!
	stdout.Reset()
	stderr.Reset()
	if code := Run([]string{"doctor", "--server", ts.URL, "--token", "totally-wrong-token-123456", "--ca-file", caPath}, &stdout, &stderr); code != 1 || !strings.Contains(stdout.String(), "token rejected by server") {
		t.Fatalf("doctor bogus token: expected exit 1 + rejected, got code=%d stdout=%s", code, stdout.String())
	}

	// `droplane stats --json` works cleanly with DROPLANE_CA_FILE.
	t.Setenv("DROPLANE_CA_FILE", caPath)
	stdout.Reset()
	stderr.Reset()
	if code := Run([]string{"stats", "--json", "--server", ts.URL, "--token", adminTok}, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), `"stats"`) {
		t.Fatalf("stats --json failed: code=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
}

func TestTrollStorePolicyBeforePublish(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("DROPLANE_CA_FILE", "")
	t.Setenv("DROPLANE_TOKEN", "policy-test-token-0123456789")
	for _, tc := range []struct {
		name      string
		status    int
		body      string
		wantError string
	}{
		{"disabled", 200, `{"authenticated":true,"role":"upload","allow_trollstore":false}`, "disabled"},
		{"legacy", 404, "", ""},
		{"unspecified", 200, `{"authenticated":true,"role":"upload"}`, ""},
		{"invalid", 200, `{}`, "invalid whoami"},
		{"rejected", 401, "", "HTTP 401"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || r.URL.Path != "/api/v1/auth/whoami" {
					t.Errorf("unexpected request before policy check: %s %s", r.Method, r.URL.Path)
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer s.Close()
			t.Setenv("DROPLANE_SERVER", s.URL)
			client := NewClient(s.URL, os.Getenv("DROPLANE_TOKEN"))
			err := client.checkPublishPolicy(t.Context(), true, false)
			if (err == nil) != (tc.wantError == "") || (err != nil && !strings.Contains(err.Error(), tc.wantError)) {
				t.Fatalf("unexpected preflight result: %v", err)
			}
			if tc.name != "disabled" {
				return
			}
			if err := client.checkPublishPolicy(t.Context(), false, true); err == nil || !strings.Contains(err.Error(), "resigning") {
				t.Fatalf("expected early signing refusal for upload token, got %v", err)
			}
			for _, args := range [][]string{
				{"publish", "ios", "missing.tipa", "--mode", "trollstore", "--app", "demo"},
				{"publish", "bundle", "--ios-testflight-url", "https://testflight.apple.com/join/ABcd1234", "--skip-asc-upload", "--ios-trollstore", "missing.tipa", "--app", "demo"},
			} {
				var out, stderr bytes.Buffer
				if code := Run(args, &out, &stderr); code != 1 || !strings.Contains(stderr.String(), "disabled") {
					t.Fatalf("expected early rejection for %v, code=%d stderr=%s", args, code, stderr.String())
				}
			}
		})
	}
}
