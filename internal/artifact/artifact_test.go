package artifact

import (
	"archive/zip"
	"bytes"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"howett.net/plist"
)

func makeZip(t *testing.T, path string, files map[string][]byte) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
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
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func makeTestPNG(t *testing.T) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 16, 16))
	for y := 0; y < 16; y++ {
		for x := 0; x < 16; x++ {
			img.Set(x, y, color.RGBA{R: 37, G: 99, B: 235, A: 255})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestExtractWebZip_UnwrapsSingleRootDir(t *testing.T) {
	tmp := t.TempDir()
	zp := filepath.Join(tmp, "site.zip")
	makeZip(t, zp, map[string][]byte{
		"dist/index.html":       []byte("<h1>Hello Droplane</h1>"),
		"dist/assets/app.js":    []byte("console.log('ok')"),
		"__MACOSX/._index.html": []byte("junk"),
		"dist/.DS_Store":        []byte("junk"),
	})

	dest := filepath.Join(tmp, "out")
	res, err := ExtractWebZip(zp, dest, 10<<20, 100)
	if err != nil {
		t.Fatalf("ExtractWebZip failed: %v", err)
	}
	if res.EntryFile != "index.html" || res.FileCount != 2 {
		t.Fatalf("unexpected result: %+v", res)
	}
	if _, err := os.Stat(filepath.Join(dest, "index.html")); err != nil {
		t.Fatalf("expected unwrapped index.html: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dest, "assets", "app.js")); err != nil {
		t.Fatalf("expected unwrapped assets/app.js: %v", err)
	}
}

func TestExtractWebZip_SecurityRejections(t *testing.T) {
	tmp := t.TempDir()

	// 1. Zip Slip traversal
	slipZip := filepath.Join(tmp, "slip.zip")
	makeZip(t, slipZip, map[string][]byte{
		"index.html":       []byte("ok"),
		"../../etc/passwd": []byte("pwned"),
	})
	if _, err := ExtractWebZip(slipZip, filepath.Join(tmp, "out1"), 1<<20, 10); err == nil {
		t.Fatal("expected Zip Slip archive to be rejected")
	}

	// 2. Absolute path
	absZip := filepath.Join(tmp, "abs.zip")
	makeZip(t, absZip, map[string][]byte{
		"/etc/evil.html": []byte("bad"),
	})
	if _, err := ExtractWebZip(absZip, filepath.Join(tmp, "out2"), 1<<20, 10); err == nil {
		t.Fatal("expected absolute path archive to be rejected")
	}

	// 3. Symlink entry
	symZip := filepath.Join(tmp, "sym.zip")
	f, err := os.Create(symZip)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	hdr := &zip.FileHeader{Name: "link.html"}
	hdr.SetMode(os.ModeSymlink | 0o777)
	w, err := zw.CreateHeader(hdr)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("/etc/passwd"))
	_ = zw.Close()
	_ = f.Close()
	if _, err := ExtractWebZip(symZip, filepath.Join(tmp, "out3"), 1<<20, 10); err == nil {
		t.Fatal("expected symlink archive to be rejected")
	}

	// 4. Uncompressed size quota (zip bomb guard)
	bigZip := filepath.Join(tmp, "big.zip")
	makeZip(t, bigZip, map[string][]byte{
		"index.html": bytes.Repeat([]byte("A"), 4096),
	})
	if _, err := ExtractWebZip(bigZip, filepath.Join(tmp, "out4"), 1024, 10); err == nil {
		t.Fatal("expected oversized archive to be rejected")
	}

	// 5. Missing HTML file
	noHTML := filepath.Join(tmp, "nohtml.zip")
	makeZip(t, noHTML, map[string][]byte{
		"readme.txt": []byte("hello"),
	})
	if _, err := ExtractWebZip(noHTML, filepath.Join(tmp, "out5"), 1<<20, 10); err == nil {
		t.Fatal("expected archive without html to be rejected")
	}
}

func TestPackDirectoryToZip_SkipsSensitiveFiles(t *testing.T) {
	tmp := t.TempDir()
	src := filepath.Join(tmp, "web")
	_ = os.MkdirAll(filepath.Join(src, ".git"), 0o755)
	_ = os.MkdirAll(filepath.Join(src, "node_modules", "pkg"), 0o755)
	_ = os.WriteFile(filepath.Join(src, "index.html"), []byte("<html>ok</html>"), 0o644)
	_ = os.WriteFile(filepath.Join(src, ".env"), []byte("SECRET=123"), 0o644)
	_ = os.WriteFile(filepath.Join(src, ".env.production"), []byte("SECRET=456"), 0o644)
	_ = os.WriteFile(filepath.Join(src, ".DS_Store"), []byte("junk"), 0o644)
	_ = os.WriteFile(filepath.Join(src, ".git", "config"), []byte("git"), 0o644)
	_ = os.WriteFile(filepath.Join(src, "node_modules", "pkg", "index.js"), []byte("nm"), 0o644)

	outZip := filepath.Join(tmp, "packed.zip")
	count, _, err := PackDirectoryToZip(src, outZip)
	if err != nil {
		t.Fatalf("PackDirectoryToZip failed: %v", err)
	}
	if count != 1 {
		t.Fatalf("expected exactly 1 safe file packed, got %d", count)
	}
}

func TestParseIPA_AdHocAndTrollStore(t *testing.T) {
	tmp := t.TempDir()

	// Encode binary Info.plist
	infoObj := map[string]any{
		"CFBundleDisplayName":        "DemoApp",
		"CFBundleIdentifier":         "com.example.demo",
		"CFBundleShortVersionString": "2.3.0",
		"CFBundleVersion":            "42",
		"MinimumOSVersion":           "16.0",
		"CFBundleIcons": map[string]any{
			"CFBundlePrimaryIcon": map[string]any{
				"CFBundleIconFiles": []string{"AppIcon60x60"},
			},
		},
	}
	infoBytes, err := plist.Marshal(infoObj, plist.BinaryFormat)
	if err != nil {
		t.Fatal(err)
	}

	// Build fake CMS-wrapped Ad-Hoc embedded.mobileprovision
	exp := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)
	provObj := map[string]any{
		"Name":               "Demo AdHoc Profile",
		"TeamName":           "Example Studio",
		"ExpirationDate":     exp,
		"ProvisionedDevices": []string{"00008110-001122334455A1B2", "00008120-009988776655C3D4"},
		"Entitlements": map[string]any{
			"get-task-allow": false,
		},
	}
	provXML, err := plist.MarshalIndent(provObj, plist.XMLFormat, "  ")
	if err != nil {
		t.Fatal(err)
	}
	cmsBlob := append(append([]byte{0x30, 0x82, 0x01, 0x00}, provXML...), []byte{0x00, 0x01}...)

	// Include a nested PlugIn Info.plist to ensure main bundle Info.plist wins.
	extInfo, _ := plist.Marshal(map[string]any{
		"CFBundleIdentifier": "com.example.demo.widget",
	}, plist.BinaryFormat)

	ipaPath := filepath.Join(tmp, "Demo.ipa")
	makeZip(t, ipaPath, map[string][]byte{
		"Payload/Demo.app/Info.plist":                        infoBytes,
		"Payload/Demo.app/embedded.mobileprovision":          cmsBlob,
		"Payload/Demo.app/AppIcon60x60@2x.png":               makeTestPNG(t),
		"Payload/Demo.app/PlugIns/Widget.appex/Info.plist":   extInfo,
	})

	parsed, err := ParseIPA(ipaPath)
	if err != nil {
		t.Fatalf("ParseIPA failed: %v", err)
	}
	if parsed.AppName != "DemoApp" || parsed.BundleID != "com.example.demo" || parsed.Version != "2.3.0" || parsed.BuildNumber != "42" {
		t.Fatalf("unexpected IPA metadata: %+v", parsed)
	}
	if parsed.SignType != "ad-hoc" || parsed.TeamName != "Example Studio" || parsed.ProvisionedDeviceCount != 2 {
		t.Fatalf("unexpected provisioning metadata: %+v", parsed)
	}
	if len(parsed.ProvisionedDeviceSuffixes) != 2 || parsed.ProvisionedDeviceSuffixes[0] != "…A1B2" {
		t.Fatalf("unexpected UDID suffixes: %+v", parsed.ProvisionedDeviceSuffixes)
	}
	if len(parsed.IconPNG) == 0 {
		t.Fatal("expected icon PNG to be extracted")
	}

	// Unsigned / TrollStore .tipa
	tipaPath := filepath.Join(tmp, "Demo.tipa")
	makeZip(t, tipaPath, map[string][]byte{
		"Payload/Demo.app/Info.plist": infoBytes,
	})
	tParsed, err := ParseIPA(tipaPath)
	if err != nil {
		t.Fatalf("ParseIPA tipa failed: %v", err)
	}
	if tParsed.SignType != "unsigned" || tParsed.BundleID != "com.example.demo" {
		t.Fatalf("unexpected tipa metadata: %+v", tParsed)
	}
}

func TestGenerateManifestPlistAndQR(t *testing.T) {
	xmlData, err := GenerateManifestPlist(
		"com.example.demo",
		"1.2.3",
		"Demo & <Test>",
		"https://drop.example.com/d/abc/Demo.ipa",
		"https://drop.example.com/i/abc",
	)
	if err != nil {
		t.Fatalf("GenerateManifestPlist failed: %v", err)
	}
	if !strings.Contains(string(xmlData), "software-package") || !strings.Contains(string(xmlData), "Demo &amp; &lt;Test&gt;") {
		t.Fatalf("manifest missing expected escaped XML fields:\n%s", string(xmlData))
	}
	if _, err := GenerateManifestPlist("", "1.0", "X", "https://drop.example.com/a.ipa", ""); err == nil {
		t.Fatal("expected error for missing bundle id")
	}

	pngBytes, err := GenerateQRPNG("https://drop.example.com/r/test", 256)
	if err != nil {
		t.Fatalf("GenerateQRPNG failed: %v", err)
	}
	if _, err := png.DecodeConfig(bytes.NewReader(pngBytes)); err != nil {
		t.Fatalf("invalid QR PNG: %v", err)
	}
	svg, err := GenerateQRSVG("https://drop.example.com/r/test")
	if err != nil || !strings.HasPrefix(svg, "<svg") {
		t.Fatalf("invalid QR SVG: err=%v", err)
	}
	termQR, err := GenerateQRTerminal("https://drop.example.com/r/test")
	if err != nil || !strings.Contains(termQR, "█") {
		t.Fatalf("invalid terminal QR: err=%v", err)
	}
}
