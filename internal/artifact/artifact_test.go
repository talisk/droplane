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
		"Payload/Demo.app/Info.plist":                      infoBytes,
		"Payload/Demo.app/embedded.mobileprovision":        cmsBlob,
		"Payload/Demo.app/AppIcon60x60@2x.png":             makeTestPNG(t),
		"Payload/Demo.app/PlugIns/Widget.appex/Info.plist": extInfo,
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

func TestParseAPK_RejectsMalformedManifestAndSpoofedV2Marker(t *testing.T) {
	tmp := t.TempDir()

	// 1. M-11: Plaintext placeholder AndroidManifest.xml must be rejected.
	badAPK := filepath.Join(tmp, "bad.apk")
	makeZip(t, badAPK, map[string][]byte{
		"AndroidManifest.xml":    []byte("not-binary-axml"),
		"META-INF/MANIFEST.MF":   []byte("Manifest-Version: 1.0\n"),
		"META-INF/CERT.SF":       []byte("Signature-Version: 1.0\n"),
		"META-INF/CERT.RSA":      []byte("fake"),
		"assets/spoof-sig-block": []byte("APK Sig Block 42"),
	})
	if _, err := ParseAPK(badAPK); err == nil {
		t.Fatal("expected malformed placeholder APK manifest to be rejected")
	}

	// 2. M-11: Valid binary AXML with spoofed "APK Sig Block 42" inside ZIP payload must NOT be treated as v2/v3 signed.
	spoofAPK := filepath.Join(tmp, "spoof.apk")
	makeZip(t, spoofAPK, map[string][]byte{
		"AndroidManifest.xml":    makeMinimalAXMLForTest("com.example.spoof"),
		"assets/spoof-sig-block": []byte("padding APK Sig Block 42 padding"),
	})
	info, err := ParseAPK(spoofAPK)
	if err != nil {
		t.Fatalf("ParseAPK on minimal valid AXML failed: %v", err)
	}
	if info.PackageName != "com.example.spoof" {
		t.Fatalf("unexpected package name: %q", info.PackageName)
	}
	if info.SignType != "unsigned" || info.SignVerified {
		t.Fatalf("expected spoofed payload sig marker to remain unsigned & unverified, got SignType=%q SignVerified=%v", info.SignType, info.SignVerified)
	}

	// 3. M-07: Oversized AndroidManifest.xml must be rejected without loading unbounded memory.
	origLimit := maxAPKManifestBytes
	maxAPKManifestBytes = 1024
	defer func() { maxAPKManifestBytes = origLimit }()

	hugeManifestAPK := filepath.Join(tmp, "huge.apk")
	makeZip(t, hugeManifestAPK, map[string][]byte{
		"AndroidManifest.xml": bytes.Repeat([]byte{0x03, 0x00}, 2048),
	})
	if _, err := ParseAPK(hugeManifestAPK); err == nil {
		t.Fatal("expected oversized AndroidManifest.xml to be rejected")
	}

	// 4. M-07: Crafted AXML with absurd stringCount (2^30) MUST be rejected by pre-validation BEFORE androidbinary allocates.
	craft := make([]byte, 36)
	craft[0], craft[1] = 0x03, 0x00
	craft[2], craft[3] = 0x08, 0x00
	craft[4] = 36
	craft[8], craft[9] = 0x01, 0x00
	craft[10], craft[11] = 28, 0
	craft[12] = 28
	craft[19] = 0x40
	if err := validateAndroidBinaryBuffer(craft, 0x0003); err == nil {
		t.Fatal("expected crafted excessive stringCount binary chunk to be rejected before allocation")
	}

	// 5. M-07: Crafted UTF-16 string declaring length exceeding buffer bounds MUST be rejected before allocation.
	craftStr := make([]byte, 48)
	craftStr[0], craftStr[1] = 0x03, 0x00 // RES_XML_TYPE
	craftStr[2], craftStr[3] = 0x08, 0x00
	craftStr[4] = 48
	craftStr[8], craftStr[9] = 0x01, 0x00 // RES_STRING_POOL_TYPE
	craftStr[10], craftStr[11] = 28, 0
	craftStr[12] = 40 // chunk size 40
	craftStr[16] = 1  // strCount = 1
	craftStr[28] = 32 // strStart = 32 (header 28 + 1*4 index)
	// index[0] = 0 at offset 8+28 = 36 (all zeros)
	// string data at offset 8+32 = 40: UTF-16 length = 0xFFFF 0xFFFF (~2B chars!)
	craftStr[40], craftStr[41] = 0xFF, 0xFF
	craftStr[42], craftStr[43] = 0xFF, 0xFF
	if err := validateAndroidBinaryBuffer(craftStr, 0x0003); err == nil {
		t.Fatal("expected crafted UTF-16 extended string length to be rejected before allocation")
	}
}

func TestParseIPA_RejectsAmbiguousMultipleAppBundlesAndDuplicateEntries(t *testing.T) {
	// H-02: IPA containing multiple Payload/*.app directories or duplicate Info.plist/embedded.mobileprovision must be rejected.
	tmp := t.TempDir()
	infoBytes, _ := plist.Marshal(map[string]any{
		"CFBundleDisplayName": "AppOne",
		"CFBundleIdentifier":  "com.example.one",
	}, plist.BinaryFormat)
	infoTwo, _ := plist.Marshal(map[string]any{
		"CFBundleDisplayName": "AppTwo",
		"CFBundleIdentifier":  "com.example.two",
	}, plist.BinaryFormat)

	multiIPA := filepath.Join(tmp, "multi.ipa")
	makeZip(t, multiIPA, map[string][]byte{
		"Payload/One.app/Info.plist": infoBytes,
		"Payload/Two.app/Info.plist": infoTwo,
	})
	if _, err := ParseIPA(multiIPA); err == nil || !strings.Contains(err.Error(), "multiple") {
		t.Fatalf("expected ambiguous multi-.app IPA to be rejected, got err=%v", err)
	}

	// Duplicate Info.plist entries inside the SAME .app bundle.
	dupInfoIPA := filepath.Join(tmp, "dup-info.ipa")
	f, err := os.Create(dupInfoIPA)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for _, b := range [][]byte{infoBytes, infoTwo} {
		w, _ := zw.Create("Payload/One.app/Info.plist")
		_, _ = w.Write(b)
	}
	_ = zw.Close()
	_ = f.Close()
	if _, err := ParseIPA(dupInfoIPA); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("expected duplicate Info.plist IPA to be rejected, got err=%v", err)
	}
}

func TestVerifyAPKWithApksigner_RejectsSourceStampSpoofMultiSignerAndTruncation(t *testing.T) {
	// M-11: Strict APK signer certificate role, completeness, and digest verification.
	tmp := t.TempDir()
	const (
		trustedDigest   = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
		untrustedDigest = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	)
	dummyAPK := filepath.Join(tmp, "app.apk")
	_ = os.WriteFile(dummyAPK, []byte("apk"), 0o600)

	writeMock := func(name, body string) string {
		p := filepath.Join(tmp, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// 1. Source Stamp matches allowlist while Signer #1 does NOT -> MUST reject as untrusted!
	stampMock := writeMock("stamp.sh", `
echo "Verified using v2 scheme (APK Signature Scheme v2): true"
echo "Number of signers: 1"
echo "Signer #1 certificate SHA-256 digest: `+untrustedDigest+`"
echo "Signer #1 public key SHA-256 digest: `+trustedDigest+`"
echo "Source Stamp Signer certificate SHA-256 digest: `+trustedDigest+`"
`)
	if _, err := VerifyAPKWithApksigner(t.Context(), dummyAPK, stampMock, []string{trustedDigest}); err == nil {
		t.Fatal("expected Source Stamp or public key digest NOT to satisfy APK signer allowlist")
	}

	// 2. Multi-signer APK where Signer #1 is trusted and Signer #2 is untrusted -> MUST reject!
	multiMock := writeMock("multi.sh", `
echo "Verified using v2 scheme (APK Signature Scheme v2): true"
echo "Number of signers: 2"
echo "Signer #1 certificate SHA-256 digest: `+trustedDigest+`"
echo "Signer #2 certificate SHA-256 digest: `+untrustedDigest+`"
`)
	if _, err := VerifyAPKWithApksigner(t.Context(), dummyAPK, multiMock, []string{trustedDigest}); err == nil {
		t.Fatal("expected multi-signer APK with untrusted Signer #2 to be rejected")
	}

	// 3. Truncated stdout (> 64 KiB) -> MUST fail closed!
	truncMock := writeMock("trunc.sh", `
echo "Verified using v2 scheme (APK Signature Scheme v2): true"
echo "Number of signers: 1"
echo "Signer #1 certificate SHA-256 digest: `+trustedDigest+`"
awk 'BEGIN { for (i=0; i<70000; i++) printf "A" }'
`)
	if _, err := VerifyAPKWithApksigner(t.Context(), dummyAPK, truncMock, []string{trustedDigest}); err == nil {
		t.Fatal("expected truncated apksigner output to fail closed")
	}

	// 4. Number of signers missing, duplicate, mismatched, or non-contiguous signer indices -> MUST fail closed!
	noCountMock := writeMock("nocount.sh", `
echo "Verified using v2 scheme (APK Signature Scheme v2): true"
echo "Signer #1 certificate SHA-256 digest: `+trustedDigest+`"
`)
	if _, err := VerifyAPKWithApksigner(t.Context(), dummyAPK, noCountMock, []string{trustedDigest}); err == nil {
		t.Fatal("expected missing Number of signers declaration to fail closed")
	}

	dupCountMock := writeMock("dupcount.sh", `
echo "Verified using v2 scheme (APK Signature Scheme v2): true"
echo "Number of signers: 2"
echo "Number of signers: 1"
echo "Signer #1 certificate SHA-256 digest: `+trustedDigest+`"
`)
	if _, err := VerifyAPKWithApksigner(t.Context(), dummyAPK, dupCountMock, []string{trustedDigest}); err == nil {
		t.Fatal("expected duplicate Number of signers declaration to fail closed")
	}

	missingMock := writeMock("missing.sh", `
echo "Verified using v2 scheme (APK Signature Scheme v2): true"
echo "Number of signers: 2"
echo "Signer #1 certificate SHA-256 digest: `+trustedDigest+`"
`)
	if _, err := VerifyAPKWithApksigner(t.Context(), dummyAPK, missingMock, []string{trustedDigest}); err == nil {
		t.Fatal("expected incomplete signer count output to fail closed")
	}

	gapMock := writeMock("gap.sh", `
echo "Verified using v2 scheme (APK Signature Scheme v2): true"
echo "Number of signers: 2"
echo "Signer #1 certificate SHA-256 digest: `+trustedDigest+`"
echo "Signer #3 certificate SHA-256 digest: `+trustedDigest+`"
`)
	if _, err := VerifyAPKWithApksigner(t.Context(), dummyAPK, gapMock, []string{trustedDigest}); err == nil {
		t.Fatal("expected non-contiguous signer indices (missing #2) to fail closed")
	}

	unparseableMock := writeMock("unparseable.sh", `
echo "Verified using v2 scheme (APK Signature Scheme v2): true"
echo "Number of signers: 2"
echo "Signer #1 certificate SHA-256 digest: `+trustedDigest+`"
echo "Signer #2 certificate SHA-256 digest: <UNPARSEABLE>"
`)
	if _, err := VerifyAPKWithApksigner(t.Context(), dummyAPK, unparseableMock, []string{trustedDigest}); err == nil {
		t.Fatal("expected unparseable Signer #2 digest line to fail closed")
	}

	// 4b. SDK-range v3.1 signer with untrusted certificate MUST be rejected!
	sdkRangeUntrustedMock := writeMock("sdkrange.sh", `
echo "Verified using v3.1 scheme (APK Signature Scheme v3.1): true"
echo "Number of signers: 1"
echo "Signer #1 certificate SHA-256 digest: `+trustedDigest+`"
echo "Signer (minSdkVersion=33) certificate SHA-256 digest: `+untrustedDigest+`"
`)
	if _, err := VerifyAPKWithApksigner(t.Context(), dummyAPK, sdkRangeUntrustedMock, []string{trustedDigest}); err == nil {
		t.Fatal("expected untrusted SDK-range signer certificate to be rejected")
	}

	// 4c. Realistic full apksigner output (including public key SHA-256 digest + lineage) MUST PASS!
	realisticMock := writeMock("realistic.sh", `
echo "Verifies"
echo "Verified using v1 scheme (JAR signing): false"
echo "Verified using v2 scheme (APK Signature Scheme v2): true"
echo "Verified using v3 scheme (APK Signature Scheme v3): true"
echo "Verified using v3.1 scheme (APK Signature Scheme v3.1): false"
echo "Verified using v4 scheme (APK Signature Scheme v4): false"
echo "Verified for SourceStamp: false"
echo "Number of signers: 1"
echo "Signer #1 certificate DN: CN=ClockWork, OU=Android, O=Google Inc."
echo "Signer #1 certificate SHA-256 digest: `+trustedDigest+`"
echo "Signer #1 certificate SHA-1 digest: 77f9bed9359a2a59a121fd52c7c46731049ac147"
echo "Signer #1 key algorithm: RSA"
echo "Signer #1 key size (bits): 2048"
echo "Signer #1 public key SHA-256 digest: `+strings.Repeat("ab", 32)+`"
echo "Signer #1 in lineage certificate SHA-256 digest: `+untrustedDigest+`"
echo "Signer #1 in lineage public key SHA-256 digest: `+strings.Repeat("cd", 32)+`"
`)
	sigRes, err := VerifyAPKWithApksigner(t.Context(), dummyAPK, realisticMock, []string{trustedDigest})
	if err != nil {
		t.Fatalf("expected realistic apksigner output with public key digest to pass, got err=%v", err)
	}
	if !sigRes.Verified || sigRes.SignerSHA256 != trustedDigest || len(sigRes.AllSignerSHA256) != 1 {
		t.Fatalf("unexpected verified apksigner result: %+v", sigRes)
	}

	// 5. Malformed digest in allowlist rejected.
	if _, err := NormalizeStrictSHA256Digest("not-a-valid-sha256-digest!!"); err == nil {
		t.Fatal("expected malformed digest rejected")
	}
}

func TestValidateAndroidBinaryBuffer_XMLExpansionBombAndTrailingBytes(t *testing.T) {
	// B-02 / M-07: Tiny AXML referencing one 30 KiB string 100 times in attributes would expand to
	// ~18 MiB in androidbinary's xmlBuffer (xml.Escape worst-case 6x) and MUST be rejected before decoding.
	bigStr := strings.Repeat("&", 30*1024) // fits in 15-bit UTF-8 pool length (<= 32767), expands 5x under xml.Escape
	axmlBomb := buildAXMLWithRepeatedAttr(bigStr, 100)
	if err := validateAndroidBinaryBuffer(axmlBomb, 0x0003); err == nil || !strings.Contains(err.Error(), "expanded android xml") {
		t.Fatalf("expected XML expansion bomb to be rejected with expanded budget error, got err=%v", err)
	}
	// Smaller count (e.g. 2 attrs) of the exact same structure must validate cleanly.
	axmlSmall := buildAXMLWithRepeatedAttr(bigStr, 2)
	if err := validateAndroidBinaryBuffer(axmlSmall, 0x0003); err != nil {
		t.Fatalf("expected small AXML to validate cleanly, got err=%v", err)
	}

	// B-02: Root-type confusion — a RES_TABLE_TYPE (0x0002) header passed as AndroidManifest.xml (expects 0x0003) MUST fail!
	tableDisguised := make([]byte, 12)
	tableDisguised[0], tableDisguised[1] = 0x02, 0x00 // RES_TABLE_TYPE
	tableDisguised[2], tableDisguised[3] = 12, 0
	putU32(tableDisguised[4:8], 12)
	if err := validateAndroidBinaryBuffer(tableDisguised, 0x0003); err == nil || !strings.Contains(err.Error(), "expected 0x0003") {
		t.Fatalf("expected RES_TABLE_TYPE passed as XML to fail root-type check, got err=%v", err)
	}
	if err := validateAndroidBinaryBuffer(axmlSmall, 0x0002); err == nil || !strings.Contains(err.Error(), "expected 0x0002") {
		t.Fatalf("expected RES_XML_TYPE passed as Table to fail root-type check, got err=%v", err)
	}

	// B-02: uint16 overflow in (HeaderSize + AttributeStart) matching androidbinary v1.0.6 xml.go:284 MUST fail!
	overflowXML := buildAXMLWithUint16AttrOverflow()
	if err := validateAndroidBinaryBuffer(overflowXML, 0x0003); err == nil || !strings.Contains(err.Error(), "overflows uint16") {
		t.Fatalf("expected uint16 attribute offset overflow to be rejected, got err=%v", err)
	}

	// Trailing unvalidated bytes inside rootSize MUST be rejected.
	validAXML := makeMinimalAXMLForTest("com.example.ok")
	withTrailing := append(append([]byte(nil), validAXML...), 0xDE, 0xAD, 0xBE, 0xEF)
	newRootSize := uint32(len(withTrailing))
	withTrailing[4] = byte(newRootSize)
	withTrailing[5] = byte(newRootSize >> 8)
	withTrailing[6] = byte(newRootSize >> 16)
	withTrailing[7] = byte(newRootSize >> 24)
	if err := validateAndroidBinaryBuffer(withTrailing, 0x0003); err == nil || !strings.Contains(err.Error(), "trailing") {
		t.Fatalf("expected trailing unvalidated bytes in AXML to be rejected, got err=%v", err)
	}

	// B-03: MeasureIPAZipUncompressed detects compressed IPA zip bomb without disk extraction.
	tmp := t.TempDir()
	bombIPA := filepath.Join(tmp, "bomb.ipa")
	makeZip(t, bombIPA, map[string][]byte{
		"Payload/Bomb.app/Info.plist": []byte("<plist/>"),
		"Payload/Bomb.app/zeros.bin":  bytes.Repeat([]byte{0}, 256*1024),
	})
	if _, _, err := MeasureIPAZipUncompressed(bombIPA, 64*1024); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected MeasureIPAZipUncompressed to reject 256 KiB payload under 64 KiB cap, got err=%v", err)
	}
	if sz, n, err := MeasureIPAZipUncompressed(bombIPA, 512*1024); err != nil || sz < 256*1024 || n != 2 {
		t.Fatalf("expected MeasureIPAZipUncompressed under 512 KiB cap to measure 2 files >=256KiB, got sz=%d n=%d err=%v", sz, n, err)
	}
}

func buildAXMLWithUint16AttrOverflow() []byte {
	// Minimal string pool with 1 string "m", followed by RES_XML_START_ELEMENT where hSize=0x8000 and attrStart=0x8000
	// so uint16(hSize + attrStart) wraps to 0 in androidbinary@v1.0.6/xml.go:284.
	var strData bytes.Buffer
	strData.WriteByte(1)
	strData.WriteByte(1)
	strData.WriteString("m")
	strData.WriteByte(0)
	spSize := uint32(28 + 4 + 4)
	sp := make([]byte, spSize)
	sp[0], sp[1] = 0x01, 0x00
	sp[2], sp[3] = 28, 0
	putU32(sp[4:8], spSize)
	putU32(sp[8:12], 1)
	putU32(sp[16:20], 1<<8)
	putU32(sp[20:24], 32)
	copy(sp[32:], strData.Bytes())

	const (
		hSize     = uint32(0x8000)
		attrStart = uint32(0x8000)
		seSize    = hSize + attrStart + 20
	)
	se := make([]byte, seSize)
	se[0], se[1] = 0x02, 0x01 // RES_XML_START_ELEMENT_TYPE
	se[2], se[3] = byte(hSize&0xFF), byte((hSize>>8)&0xFF)
	putU32(se[4:8], seSize)
	putU32(se[hSize:hSize+4], 0xFFFFFFFF)
	putU32(se[hSize+4:hSize+8], 0)
	se[hSize+8], se[hSize+9] = byte(attrStart&0xFF), byte((attrStart>>8)&0xFF)
	se[hSize+10], se[hSize+11] = 20, 0
	se[hSize+12], se[hSize+13] = 1, 0

	rootSize := uint32(8) + spSize + seSize
	root := make([]byte, 8, rootSize)
	root[0], root[1] = 0x03, 0x00
	root[2], root[3] = 8, 0
	putU32(root[4:8], rootSize)
	root = append(root, sp...)
	root = append(root, se...)
	return root
}

func buildAXMLWithRepeatedAttr(val string, attrCount int) []byte {
	// Build minimal RES_XML_TYPE with 1 UTF-8 string pool containing [tag, attr, val]
	// and a single RES_XML_START_ELEMENT referencing val `attrCount` times.
	strs := []string{"manifest", "a", val}
	var strData bytes.Buffer
	offsets := make([]uint32, len(strs))
	for i, s := range strs {
		offsets[i] = uint32(strData.Len())
		writeUTF8Len(&strData, len(s)) // utf16 len (ASCII == byte len)
		writeUTF8Len(&strData, len(s)) // utf8 byte len
		strData.WriteString(s)
		strData.WriteByte(0)
	}
	for strData.Len()%4 != 0 {
		strData.WriteByte(0)
	}
	spHeaderSize := uint32(28)
	strStart := spHeaderSize + uint32(len(strs))*4
	spSize := strStart + uint32(strData.Len())
	sp := make([]byte, spSize)
	sp[0], sp[1] = 0x01, 0x00 // RES_STRING_POOL_TYPE
	sp[2], sp[3] = 28, 0
	putU32(sp[4:8], spSize)
	putU32(sp[8:12], uint32(len(strs)))
	putU32(sp[16:20], 1<<8) // UTF8_FLAG
	putU32(sp[20:24], strStart)
	for i, off := range offsets {
		putU32(sp[28+i*4:32+i*4], off)
	}
	copy(sp[strStart:], strData.Bytes())

	// RES_XML_START_ELEMENT_TYPE: node header(16) + attrExt(20) + attrCount*20
	seHeaderSize := uint32(16)
	seSize := seHeaderSize + 20 + uint32(attrCount)*20
	se := make([]byte, seSize)
	se[0], se[1] = 0x02, 0x01 // RES_XML_START_ELEMENT_TYPE
	se[2], se[3] = 16, 0
	putU32(se[4:8], seSize)
	putU32(se[8:12], 1)           // line
	putU32(se[12:16], 0xFFFFFFFF) // comment
	putU32(se[16:20], 0xFFFFFFFF) // elem NS
	putU32(se[20:24], 0)          // elem Name = "manifest"
	se[24], se[25] = 20, 0        // attrStart
	se[26], se[27] = 20, 0        // attrSize
	se[28], se[29] = byte(attrCount), byte(attrCount>>8)
	for i := 0; i < attrCount; i++ {
		off := 36 + i*20
		putU32(se[off:off+4], 0xFFFFFFFF) // attr NS
		putU32(se[off+4:off+8], 1)        // attr Name = "a"
		putU32(se[off+8:off+12], 2)       // attr RawValue = val (32 KiB!)
		se[off+12], se[off+13] = 8, 0     // ResValue size
		se[off+15] = 0x03                 // TYPE_STRING
		putU32(se[off+16:off+20], 2)
	}

	rootSize := uint32(8) + spSize + seSize
	root := make([]byte, 8, rootSize)
	root[0], root[1] = 0x03, 0x00 // RES_XML_TYPE
	root[2], root[3] = 8, 0
	putU32(root[4:8], rootSize)
	root = append(root, sp...)
	root = append(root, se...)
	return root
}

func writeUTF8Len(b *bytes.Buffer, n int) {
	if n >= 0x80 {
		b.WriteByte(byte((n>>8)&0x7F) | 0x80)
		b.WriteByte(byte(n & 0xFF))
	} else {
		b.WriteByte(byte(n))
	}
}

func putU32(dst []byte, v uint32) {
	dst[0] = byte(v)
	dst[1] = byte(v >> 8)
	dst[2] = byte(v >> 16)
	dst[3] = byte(v >> 24)
}

func TestVerifyAPKWithApksigner_RealLocalSDKIfInstalled(t *testing.T) {
	// B-04 real-tool regression test: verify real Android SDK apksigner output compatibility
	// across installed build-tools versions when running on a workstation with Android Studio/SDK.
	sampleAPK := "/Applications/Android Studio.app/Contents/plugins/android/resources/apks/ComplicationWatchFace.apk"
	jbrHome := "/Applications/Android Studio.app/Contents/jbr/Contents/Home"
	if _, err := os.Stat(sampleAPK); err != nil {
		t.Skip("local Android Studio sample APK not present")
	}
	if _, err := os.Stat(jbrHome); err == nil && os.Getenv("JAVA_HOME") == "" {
		t.Setenv("JAVA_HOME", jbrHome)
	}
	homeDir, _ := os.UserHomeDir()
	versions := []string{"30.0.3", "34.0.0", "36.0.0"}
	tested := 0
	for _, ver := range versions {
		bin := filepath.Join(homeDir, "Library", "Android", "sdk", "build-tools", ver, "apksigner")
		if _, err := os.Stat(bin); err != nil {
			continue
		}
		tested++
		res, err := VerifyAPKWithApksigner(t.Context(), sampleAPK, bin, nil)
		if err != nil {
			t.Fatalf("apksigner %s rejected real signed APK: %v", ver, err)
		}
		if !res.Verified || len(res.SignerSHA256) != 64 {
			t.Fatalf("apksigner %s returned unexpected result: %+v", ver, res)
		}
		// Verify allowlist check passes with its real digest and fails with a wrong digest.
		if _, err := VerifyAPKWithApksigner(t.Context(), sampleAPK, bin, []string{res.SignerSHA256}); err != nil {
			t.Fatalf("apksigner %s failed allowlist match: %v", ver, err)
		}
		if _, err := VerifyAPKWithApksigner(t.Context(), sampleAPK, bin, []string{"0000000000000000000000000000000000000000000000000000000000000000"}); err == nil {
			t.Fatalf("apksigner %s unexpectedly accepted wrong allowlist digest", ver)
		}
	}
	if tested == 0 {
		t.Skip("no local Android SDK build-tools apksigner installed")
	}
	// Also verify ParseAPK (including validateAndroidBinaryBuffer) succeeds cleanly on the real APK.
	info, err := ParseAPK(sampleAPK)
	if err != nil {
		t.Fatalf("ParseAPK failed on real signed APK: %v", err)
	}
	if info.PackageName == "" {
		t.Fatalf("expected non-empty package name from real APK")
	}
}

func TestExtractWebZipWithBudget_AbortsBeforeWritingOverBudget(t *testing.T) {
	// M-08: Pre-write budget callback aborts extraction BEFORE writing past allowed bytes.
	tmp := t.TempDir()
	zp := filepath.Join(tmp, "big.zip")
	makeZip(t, zp, map[string][]byte{
		"index.html": bytes.Repeat([]byte("A"), 64*1024),
	})
	var budgetUsed int64
	const limit = 8 * 1024
	dest := filepath.Join(tmp, "out")
	_, err := ExtractWebZipWithBudget(zp, dest, 1<<20, 100, func(delta int64) error {
		if budgetUsed+delta > limit {
			return os.ErrPermission
		}
		budgetUsed += delta
		return nil
	})
	if err == nil {
		t.Fatal("expected ExtractWebZipWithBudget to abort when budget exceeded")
	}
	if fi, statErr := os.Stat(filepath.Join(dest, "index.html")); statErr == nil && fi.Size() > limit {
		t.Fatalf("expected file on disk <= %d bytes before abort, got %d", limit, fi.Size())
	}
}

func TestParseIPA_BoundsAndCodeSignatureDetection(t *testing.T) {
	tmp := t.TempDir()
	infoBytes, _ := plist.Marshal(map[string]any{
		"CFBundleDisplayName":        "BoundedApp",
		"CFBundleIdentifier":         "com.example.bounded",
		"CFBundleShortVersionString": "1.0.0",
		"CFBundleVersion":            "1",
	}, plist.BinaryFormat)

	// 1. M-07: Symlink inside IPA must be rejected.
	symIPA := filepath.Join(tmp, "sym.ipa")
	f, err := os.Create(symIPA)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	w, _ := zw.Create("Payload/Bounded.app/Info.plist")
	_, _ = w.Write(infoBytes)
	hdr := &zip.FileHeader{Name: "Payload/Bounded.app/escape"}
	hdr.SetMode(os.ModeSymlink | 0o777)
	sw, _ := zw.CreateHeader(hdr)
	_, _ = sw.Write([]byte("/etc/passwd"))
	_ = zw.Close()
	_ = f.Close()
	if _, err := ParseIPA(symIPA); err == nil {
		t.Fatal("expected IPA containing symlink to be rejected")
	}

	// 2. M-11: IPA with mobileprovision but NO _CodeSignature/CodeResources reports HasCodeSignature=false and SignVerified=false.
	provXML, _ := plist.MarshalIndent(map[string]any{
		"Name":               "Test AdHoc",
		"TeamName":           "Test Team",
		"ExpirationDate":     time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC),
		"ProvisionedDevices": []string{"00008110-12345678"},
	}, plist.XMLFormat, "  ")
	noSigIPA := filepath.Join(tmp, "nosig.ipa")
	makeZip(t, noSigIPA, map[string][]byte{
		"Payload/Bounded.app/Info.plist":               infoBytes,
		"Payload/Bounded.app/embedded.mobileprovision": append([]byte("CMS"), provXML...),
	})
	parsed, err := ParseIPA(noSigIPA)
	if err != nil {
		t.Fatalf("ParseIPA failed: %v", err)
	}
	if parsed.HasCodeSignature || parsed.SignVerified {
		t.Fatalf("expected HasCodeSignature=false and SignVerified=false, got %+v", parsed)
	}

	// 3. M-07: Oversized PNG dimensions must be rejected by NormalizePNG.
	bigImg := image.NewGray(image.Rect(0, 0, maxIconDimension+1, 8))
	var bigPNG bytes.Buffer
	if err := png.Encode(&bigPNG, bigImg); err != nil {
		t.Fatal(err)
	}
	if _, err := NormalizePNG(bigPNG.Bytes()); err == nil {
		t.Fatal("expected oversized PNG dimension to be rejected")
	}
}

func TestInspectWebZip_AndPackDirectoryManifest(t *testing.T) {
	// M-13: InspectWebZip detects sensitive entries inside pre-built ZIP archives;
	// PackDirectoryToZipWithManifest skips expanded sensitive files and creates 0600 zip.
	tmp := t.TempDir()
	badZip := filepath.Join(tmp, "leaky.zip")
	makeZip(t, badZip, map[string][]byte{
		"index.html": []byte("<h1>hi</h1>"),
		".env.local": []byte("SECRET=1"),
		"id_rsa":     []byte("private-key"),
	})
	insp, err := InspectWebZip(badZip)
	if err != nil {
		t.Fatalf("InspectWebZip failed: %v", err)
	}
	if len(insp.Files) != 3 || len(insp.SensitivePaths) < 2 {
		t.Fatalf("expected sensitive entries detected, files=%v sensitive=%v", insp.Files, insp.SensitivePaths)
	}

	src := filepath.Join(tmp, "dist")
	_ = os.MkdirAll(src, 0o755)
	_ = os.WriteFile(filepath.Join(src, "index.html"), []byte("<h1>ok</h1>"), 0o644)
	_ = os.WriteFile(filepath.Join(src, "secret.pem"), []byte("key"), 0o644)
	_ = os.WriteFile(filepath.Join(src, "app.p12"), []byte("p12"), 0o644)
	_ = os.WriteFile(filepath.Join(src, "droplane.yaml"), []byte("app: demo"), 0o644)

	outZip := filepath.Join(tmp, "out.zip")
	packedFiles, _, err := PackDirectoryToZipWithManifest(src, outZip)
	if err != nil {
		t.Fatalf("PackDirectoryToZipWithManifest failed: %v", err)
	}
	if len(packedFiles) != 1 || packedFiles[0] != "index.html" {
		t.Fatalf("expected only index.html packed, got %v", packedFiles)
	}
	if fi, err := os.Stat(outZip); err != nil || fi.Mode().Perm()&0o077 != 0 {
		t.Fatalf("expected 0600 permissions on packed zip, got err=%v mode=%v", err, fi.Mode().Perm())
	}
}

func makeMinimalAXMLForTest(pkgName string) []byte {
	stringsList := []string{"manifest", "package", pkgName}
	var strData bytes.Buffer
	offsets := make([]uint32, len(stringsList))
	for i, s := range stringsList {
		offsets[i] = uint32(strData.Len())
		b := []byte(s)
		strData.WriteByte(byte(len(b)))
		strData.WriteByte(byte(len(b)))
		strData.Write(b)
		strData.WriteByte(0)
	}
	for strData.Len()%4 != 0 {
		strData.WriteByte(0)
	}
	spHeaderSize := uint16(28)
	stringsStart := uint32(spHeaderSize) + uint32(len(offsets)*4)
	spSize := stringsStart + uint32(strData.Len())
	var sp bytes.Buffer
	writeU16 := func(b *bytes.Buffer, v uint16) { b.Write([]byte{byte(v), byte(v >> 8)}) }
	writeU32 := func(b *bytes.Buffer, v uint32) {
		b.Write([]byte{byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24)})
	}
	writeU16(&sp, 0x0001)
	writeU16(&sp, spHeaderSize)
	writeU32(&sp, spSize)
	writeU32(&sp, uint32(len(stringsList)))
	writeU32(&sp, 0)
	writeU32(&sp, 1<<8)
	writeU32(&sp, stringsStart)
	writeU32(&sp, 0)
	for _, off := range offsets {
		writeU32(&sp, off)
	}
	sp.Write(strData.Bytes())

	var startEl bytes.Buffer
	writeU16(&startEl, 0x0102)
	writeU16(&startEl, 16)
	writeU32(&startEl, 36+20)
	writeU32(&startEl, 1)
	writeU32(&startEl, 0xFFFFFFFF)
	writeU32(&startEl, 0xFFFFFFFF)
	writeU32(&startEl, 0)
	writeU16(&startEl, 20)
	writeU16(&startEl, 20)
	writeU16(&startEl, 1)
	writeU16(&startEl, 0)
	writeU16(&startEl, 0)
	writeU16(&startEl, 0)
	writeU32(&startEl, 0xFFFFFFFF)
	writeU32(&startEl, 1)
	writeU32(&startEl, 2)
	writeU16(&startEl, 8)
	startEl.WriteByte(0)
	startEl.WriteByte(0x03)
	writeU32(&startEl, 2)

	var endEl bytes.Buffer
	writeU16(&endEl, 0x0103)
	writeU16(&endEl, 16)
	writeU32(&endEl, 24)
	writeU32(&endEl, 1)
	writeU32(&endEl, 0xFFFFFFFF)
	writeU32(&endEl, 0xFFFFFFFF)
	writeU32(&endEl, 0)

	totalSize := uint32(8 + sp.Len() + startEl.Len() + endEl.Len())
	var out bytes.Buffer
	writeU16(&out, 0x0003)
	writeU16(&out, 8)
	writeU32(&out, totalSize)
	out.Write(sp.Bytes())
	out.Write(startEl.Bytes())
	out.Write(endEl.Bytes())
	return out.Bytes()
}
