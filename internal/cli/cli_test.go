package cli

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"howett.net/plist"

	"github.com/talisk/droplane/internal/model"
	"github.com/talisk/droplane/internal/server"
)

func TestCLIEndToEnd_AllModes(t *testing.T) {
	dataDir := t.TempDir()
	adminTok := "cli-test-admin-token-0123456789"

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
	}
	_ = zw.Close()
	_ = f.Close()
}
