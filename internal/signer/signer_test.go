package signer

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"howett.net/plist"

	"github.com/talisk/droplane/internal/artifact"
)

func TestZSignConfigValidation(t *testing.T) {
	var empty ZSignConfig
	if empty.Enabled() {
		t.Fatal("empty ZSignConfig should not be enabled")
	}
	if err := ResignWithZSign(context.Background(), empty, "in.ipa", "out.ipa"); err == nil {
		t.Fatal("expected error when zsign config is empty")
	}
	if _, err := (ZSignConfig{P12Path: "missing-profile"}).CheckSigningMaterial(time.Now()); err == nil {
		t.Fatal("partial signing configuration must fail")
	}
}

func TestSigningCertificatePolicy(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	leaf := &x509.Certificate{NotBefore: now, NotAfter: now.Add(time.Hour), Raw: []byte("fixture")}
	profile := SigningProfile{developerCertificates: [][]byte{leaf.Raw}}
	for _, at := range []time.Time{leaf.NotBefore, leaf.NotAfter} {
		if err := profile.validateSigningCertificate(leaf, at); err != nil {
			t.Errorf("valid leaf rejected at %s: %v", at, err)
		}
	}
	for _, at := range []time.Time{leaf.NotBefore.Add(-time.Second), leaf.NotAfter.Add(time.Second)} {
		if err := profile.validateSigningCertificate(leaf, at); err == nil {
			t.Errorf("leaf accepted outside its validity period at %s", at)
		}
	}
	profile.developerCertificates = [][]byte{[]byte("different-leaf")}
	if err := profile.validateSigningCertificate(leaf, now); err == nil {
		t.Error("leaf outside profile's certificate list accepted")
	}
}

func TestPrepareTrollStorePackage_StripsProvisionAndPseudoSignsOnMac(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("native codesign test runs on macOS")
	}
	if _, err := exec.LookPath("codesign"); err != nil {
		t.Skip("codesign not available")
	}

	tmp := t.TempDir()
	appDir := filepath.Join(tmp, "MiniTroll.app")
	if err := os.MkdirAll(appDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Copy a tiny signed/unsigned native Mach-O executable (/usr/bin/true) into the app bundle so codesign -s - genuinely runs.
	trueBytes, err := os.ReadFile("/usr/bin/true")
	if err != nil {
		t.Skipf("cannot read /usr/bin/true: %v", err)
	}
	if err := os.WriteFile(filepath.Join(appDir, "MiniTroll"), trueBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	infoBytes, _ := plist.MarshalIndent(map[string]any{
		"CFBundleExecutable":         "MiniTroll",
		"CFBundleIdentifier":         "com.example.minitroll",
		"CFBundleDisplayName":        "MiniTroll",
		"CFBundleShortVersionString": "1.0.0",
		"CFBundleVersion":            "1",
		"CFBundlePackageType":        "APPL",
	}, plist.XMLFormat, "  ")
	if err := os.WriteFile(filepath.Join(appDir, "Info.plist"), infoBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	// Put a dummy embedded.mobileprovision that TrollStore prep MUST strip.
	if err := os.WriteFile(filepath.Join(appDir, "embedded.mobileprovision"), []byte("dummy-profile"), 0o644); err != nil {
		t.Fatal(err)
	}

	prep, err := PrepareTrollStorePackage(context.Background(), appDir, IOSOptions{})
	if err != nil {
		t.Fatalf("PrepareTrollStorePackage failed: %v", err)
	}
	defer prep.Cleanup()

	if filepath.Ext(prep.Path) != ".tipa" {
		t.Fatalf("expected .tipa output, got %s", prep.Path)
	}
	if prep.BundleID != "com.example.minitroll" || prep.SignType != "trollstore" {
		t.Fatalf("unexpected prepared metadata: %+v", prep)
	}

	// Verify embedded.mobileprovision was stripped and Info.plist is intact inside the .tipa.
	zr, err := zip.OpenReader(prep.Path)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	for _, f := range zr.File {
		if filepath.Base(f.Name) == "embedded.mobileprovision" {
			t.Fatalf("expected embedded.mobileprovision to be stripped from .tipa, found %s", f.Name)
		}
	}

	parsed, err := artifact.ParseIPA(prep.Path)
	if err != nil {
		t.Fatalf("ParseIPA on generated .tipa failed: %v", err)
	}
	if parsed.SignType != "unsigned" {
		t.Fatalf("expected unsigned profile state on TrollStore .tipa, got %s", parsed.SignType)
	}
}

func TestIOSRepack_RejectsSymlinksAndTraversalOutsideWorkDir(t *testing.T) {
	// H-03: Malicious .ipa or .app containing symlinks pointing outside the working directory must be rejected
	// and never modify external files.
	tmp := t.TempDir()
	outsideFile := filepath.Join(tmp, "outside-canary.txt")
	if err := os.WriteFile(outsideFile, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Case 1: .ipa with a symlink named Payload/Evil.app/embedded.mobileprovision -> outsideFile
	evilIPA := filepath.Join(tmp, "evil.ipa")
	f, err := os.Create(evilIPA)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	infoBytes, _ := plist.Marshal(map[string]any{
		"CFBundleExecutable":         "Evil",
		"CFBundleIdentifier":         "com.example.evil",
		"CFBundleDisplayName":        "Evil",
		"CFBundleShortVersionString": "1.0",
		"CFBundleVersion":            "1",
	}, plist.BinaryFormat)
	w, _ := zw.Create("Payload/Evil.app/Info.plist")
	_, _ = w.Write(infoBytes)
	hdr := &zip.FileHeader{Name: "Payload/Evil.app/embedded.mobileprovision"}
	hdr.SetMode(os.ModeSymlink | 0o777)
	sw, _ := zw.CreateHeader(hdr)
	_, _ = sw.Write([]byte(outsideFile))
	_ = zw.Close()
	_ = f.Close()

	if _, err := PrepareTrollStorePackage(context.Background(), evilIPA, IOSOptions{}); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink inside .ipa to be rejected with symlink error, got %v", err)
	}
	got, err := os.ReadFile(outsideFile)
	if err != nil || string(got) != "untouched" {
		t.Fatalf("outside canary file was affected! err=%v content=%q", err, string(got))
	}

	// Case 2: .app directory containing a symlink to outsideFile
	evilApp := filepath.Join(tmp, "Evil.app")
	if err := os.MkdirAll(evilApp, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(evilApp, "Info.plist"), infoBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(evilApp, "embedded.mobileprovision")); err != nil {
		t.Fatal(err)
	}
	if _, err := PrepareTrollStorePackage(context.Background(), evilApp, IOSOptions{}); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink inside .app directory to be rejected with symlink error, got %v", err)
	}
	got, err = os.ReadFile(outsideFile)
	if err != nil || string(got) != "untouched" {
		t.Fatalf("outside canary file was affected by .app symlink! err=%v content=%q", err, string(got))
	}

	// Case 3: .xcarchive with symlinked Products ancestor directory pointing outside must be rejected.
	outsideApps := filepath.Join(tmp, "outside-products")
	_ = os.MkdirAll(filepath.Join(outsideApps, "Applications", "Legit.app"), 0o755)
	_ = os.WriteFile(filepath.Join(outsideApps, "Applications", "Legit.app", "Info.plist"), infoBytes, 0o644)
	evilArchive := filepath.Join(tmp, "Evil.xcarchive")
	_ = os.MkdirAll(evilArchive, 0o755)
	if err := os.Symlink(outsideApps, filepath.Join(evilArchive, "Products")); err != nil {
		t.Fatal(err)
	}
	if _, err := PrepareTrollStorePackage(context.Background(), evilArchive, IOSOptions{}); err == nil || !strings.Contains(err.Error(), "safe directory") {
		t.Fatalf("expected symlinked xcarchive Products ancestor to be rejected, got %v", err)
	}

	// Case 4: External symlinked entitlements file must be rejected.
	goodApp := filepath.Join(tmp, "Good.app")
	_ = os.MkdirAll(goodApp, 0o755)
	_ = os.WriteFile(filepath.Join(goodApp, "Info.plist"), infoBytes, 0o644)
	entLink := filepath.Join(tmp, "ent-link.plist")
	_ = os.Symlink(outsideFile, entLink)
	if _, err := PrepareTrollStorePackage(context.Background(), goodApp, IOSOptions{EntitlementsPath: entLink}); err == nil || !strings.Contains(err.Error(), "regular non-symlink") {
		t.Fatalf("expected symlinked entitlements path to be rejected, got %v", err)
	}
}

func TestZSign_NoPasswordInArgvOrEnvAndProfileValidation(t *testing.T) {
	// H-02: ValidateBundleIDAgainstProfile & P12 extraction via openssl fd:3 (no password in zsign argv/env).
	tmp := t.TempDir()

	// 1. Profile entitlement & Team ID check
	provXML, _ := plist.MarshalIndent(map[string]any{
		"Name":           "Corp Wildcard",
		"TeamName":       "Corp",
		"TeamIdentifier": []string{"ABC1234567"},
		"ExpirationDate": time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC),
		"Entitlements": map[string]any{
			"application-identifier": "ABC1234567.com.corp.*",
		},
	}, plist.XMLFormat, "  ")
	provPath := filepath.Join(tmp, "corp.mobileprovision")
	if err := os.WriteFile(provPath, append([]byte("CMS"), provXML...), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ValidateBundleIDAgainstProfile(provPath, "com.corp.demo", "ABC1234567"); err != nil {
		t.Fatalf("expected matching bundle id and team to pass: %v", err)
	}
	if err := ValidateBundleIDAgainstProfile(provPath, "com.corp.demo", "WRONGTEAM9"); err == nil {
		t.Fatal("expected mismatched team id to be rejected")
	}
	if err := ValidateBundleIDAgainstProfile(provPath, "com.other.evil"); err == nil {
		t.Fatal("expected non-matching bundle id to be rejected")
	}

	// 1b. Apple QA1879: legacy App ID Prefix != TeamIdentifier must validate each independently!
	legacyProvXML, _ := plist.MarshalIndent(map[string]any{
		"Name":                        "Legacy Prefix Profile",
		"TeamName":                    "Corp",
		"TeamIdentifier":              []string{"NEWTEAM999"},
		"ApplicationIdentifierPrefix": []string{"OLDAPPID12"},
		"ExpirationDate":              time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC),
		"Entitlements": map[string]any{
			"application-identifier": "OLDAPPID12.com.corp.legacy",
		},
	}, plist.XMLFormat, "  ")
	legacyProvPath := filepath.Join(tmp, "legacy.mobileprovision")
	_ = os.WriteFile(legacyProvPath, append([]byte("CMS"), legacyProvXML...), 0o600)
	if err := ValidateBundleIDAgainstProfile(legacyProvPath, "com.corp.legacy", "NEWTEAM999"); err != nil {
		t.Fatalf("expected legacy prefix profile with matching TeamIdentifier to pass: %v", err)
	}
	if err := ValidateBundleIDAgainstProfile(legacyProvPath, "com.corp.legacy", "OLDAPPID12"); err == nil {
		t.Fatal("expected App ID Prefix NOT to satisfy TeamIdentifier allowlist")
	}

	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not available for P12 test")
	}

	// 2. Generate a real encrypted PKCS#12 file using openssl.
	const p12Pass = "SuperSecretP12Pass!9988"
	keyPath := filepath.Join(tmp, "k.pem")
	certPath := filepath.Join(tmp, "c.pem")
	p12Path := filepath.Join(tmp, "cert.p12")

	cmd := exec.Command("openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", keyPath, "-out", certPath,
		"-days", "1", "-nodes", "-subj", "/CN=DroplaneTest")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("openssl req failed: %v (%s)", err, string(out))
	}
	cmd = exec.Command("openssl", "pkcs12", "-export", "-inkey", keyPath, "-in", certPath, "-out", p12Path, "-passout", "pass:"+p12Pass)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("openssl pkcs12 export failed: %v (%s)", err, string(out))
	}

	// 3. Create a mock zsign script that records its argv & env, verifies key/cert PEM files exist, and writes output.
	logPath := filepath.Join(tmp, "zsign-inspect.log")
	mockZSign := filepath.Join(tmp, "mock-zsign.sh")
	script := `#!/bin/sh
echo "ARGS:$*" > "` + logPath + `"
env >> "` + logPath + `"
OUT=""
KEY=""
CERT=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) OUT="$2"; shift 2 ;;
    -k) KEY="$2"; shift 2 ;;
    -c) CERT="$2"; shift 2 ;;
    -t) TMPARG="$2"; shift 2 ;;
    -m|-b|-n|-z) shift 2 ;;
    *) shift ;;
  esac
done
[ -f "$KEY" ] || exit 11
[ -f "$CERT" ] || exit 12
[ -n "$TMPARG" ] || exit 13
[ -d "$TMPARG" ] || exit 14
echo "TMPARG:$TMPARG" >> "` + logPath + `"
echo "KEYDIR:$(dirname "$KEY")" >> "` + logPath + `"
echo "KEYMODE:$(ls -ld "$KEY" | awk '{print $1}')" >> "` + logPath + `"
cp "$1" "$OUT" 2>/dev/null || echo "signed-ipa" > "$OUT"
`
	if err := os.WriteFile(mockZSign, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	inIPA := filepath.Join(tmp, "in.ipa")
	outIPA := filepath.Join(tmp, "out.ipa")
	_ = os.WriteFile(inIPA, []byte("input-ipa"), 0o600)

	t.Setenv("DROPLANE_ADMIN_TOKEN", "should-not-leak-to-zsign-env")
	cfg := ZSignConfig{
		BinaryPath:    mockZSign,
		P12Path:       p12Path,
		P12Password:   p12Pass,
		ProvisionPath: provPath,
	}
	if err := ResignWithZSign(context.Background(), cfg, inIPA, outIPA); err != nil {
		t.Fatalf("ResignWithZSign failed: %v", err)
	}

	logBytes, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	logText := string(logBytes)
	if strings.Contains(logText, p12Pass) {
		t.Fatalf("zsign argv or env leaked P12 password!\n%s", logText)
	}
	if strings.Contains(logText, " -p ") {
		t.Fatalf("zsign must not be invoked with -p flag!\n%s", logText)
	}
	if strings.Contains(logText, "DROPLANE_ADMIN_TOKEN") {
		t.Fatalf("zsign inherited sensitive parent env var!\n%s", logText)
	}
	// Verify extracted temp PEM directory was actually created with owner-only 0600 key (-rw-------)
	// and deleted after ResignWithZSign returned.
	foundKeyDir := false
	foundKeyMode600 := false
	foundTmpArg := false
	for _, line := range strings.Split(logText, "\n") {
		if strings.HasPrefix(line, "TMPARG:") {
			foundTmpArg = true
		}
		if strings.HasPrefix(line, "KEYDIR:") {
			foundKeyDir = true
			keyDir := strings.TrimSpace(strings.TrimPrefix(line, "KEYDIR:"))
			if _, err := os.Stat(keyDir); !os.IsNotExist(err) {
				t.Fatalf("expected temp PEM directory %s to be deleted after signing", keyDir)
			}
		}
		if strings.HasPrefix(line, "KEYMODE:-rw-------") {
			foundKeyMode600 = true
		}
	}
	if !foundKeyDir || !foundKeyMode600 || !foundTmpArg {
		t.Fatalf("expected TMPARG, KEYDIR, and KEYMODE:-rw------- in zsign inspect log, got:\n%s", logText)
	}
}

func TestZSign_EnforcesMaxOutputBytesLimit(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell mock script test runs on Unix")
	}
	tmp := t.TempDir()
	provPath := filepath.Join(tmp, "p.mobileprovision")
	keyPath := filepath.Join(tmp, "k.pem")
	inIPA := filepath.Join(tmp, "in.ipa")
	outIPA := filepath.Join(tmp, "out.ipa")
	_ = os.WriteFile(provPath, []byte("prov"), 0o600)
	_ = os.WriteFile(keyPath, []byte("key"), 0o600)
	_ = os.WriteFile(inIPA, []byte("in"), 0o600)

	// 1. Mock zsign attempts to write 256 KiB output while MaxOutputBytes caps it at 16 KiB.
	mockZSign := filepath.Join(tmp, "big-zsign.sh")
	script := `#!/bin/sh
OUT=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) OUT="$2"; shift 2 ;;
    -k|-c|-m|-b|-n|-z|-t) shift 2 ;;
    *) shift ;;
  esac
done
dd if=/dev/zero of="$OUT" bs=1024 count=256 2>/dev/null
`
	if err := os.WriteFile(mockZSign, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	cfg := ZSignConfig{
		BinaryPath:     mockZSign,
		P12Path:        keyPath,
		ProvisionPath:  provPath,
		MaxOutputBytes: 16 * 1024,
		TempBaseDir:    tmp,
	}
	err := ResignWithZSign(context.Background(), cfg, inIPA, outIPA)
	if !errors.Is(err, ErrZSignOutputLimitExceeded) {
		t.Fatalf("expected ErrZSignOutputLimitExceeded, got %v", err)
	}
	if _, statErr := os.Stat(outIPA); !os.IsNotExist(statErr) {
		t.Fatalf("expected oversized partial output IPA to be deleted on abort")
	}

	// 2. B-03: Mock zsign unpacks files into -t <temp_folder> exceeding MaxTotalWorkBytes -> watchdog kills process group!
	unpackZSign := filepath.Join(tmp, "unpack-zsign.sh")
	unpackScript := `#!/bin/sh
TMPDIR_ARG=""
OUT=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) OUT="$2"; shift 2 ;;
    -t) TMPDIR_ARG="$2"; shift 2 ;;
    -k|-c|-m|-b|-n|-z) shift 2 ;;
    *) shift ;;
  esac
done
for i in 1 2 3 4 5 6 7 8; do
  dd if=/dev/zero of="$TMPDIR_ARG/unpack-$i.bin" bs=1024 count=8 2>/dev/null
  sleep 0.02
done
echo ok > "$OUT"
`
	if err := os.WriteFile(unpackZSign, []byte(unpackScript), 0o700); err != nil {
		t.Fatal(err)
	}
	unpackCfg := ZSignConfig{
		BinaryPath:        unpackZSign,
		P12Path:           keyPath,
		ProvisionPath:     provPath,
		MaxOutputBytes:    32 * 1024,
		MaxTotalWorkBytes: 24 * 1024,
		TempBaseDir:       tmp,
	}
	if err := ResignWithZSign(context.Background(), unpackCfg, inIPA, outIPA); !errors.Is(err, ErrZSignOutputLimitExceeded) {
		t.Fatalf("expected ErrZSignOutputLimitExceeded when -t temp folder exceeds MaxTotalWorkBytes, got %v", err)
	}

	// 3. B-03: Context cancellation kills the entire child process group promptly (cmd.Cancel).
	cancelZSign := filepath.Join(tmp, "cancel-zsign.sh")
	childPIDFile := filepath.Join(tmp, "child.pid")
	cancelScript := `#!/bin/sh
sleep 30 &
echo $! > "` + childPIDFile + `"
wait
`
	if err := os.WriteFile(cancelZSign, []byte(cancelScript), 0o700); err != nil {
		t.Fatal(err)
	}
	cctx, ccancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer ccancel()
	cancelCfg := ZSignConfig{
		BinaryPath:     cancelZSign,
		P12Path:        keyPath,
		ProvisionPath:  provPath,
		MaxOutputBytes: 64 * 1024,
		TempBaseDir:    tmp,
	}
	start := time.Now()
	if err := ResignWithZSign(cctx, cancelCfg, inIPA, outIPA); err == nil {
		t.Fatal("expected canceled zsign execution to return error")
	}
	if elapsed := time.Since(start); elapsed > 4*time.Second {
		t.Fatalf("expected canceled zsign process group to terminate promptly, took %v", elapsed)
	}

	// 4. B-03: buildZSignCommand MUST floor ulimit -f KiB blocks (8193 B -> 8 KiB = 8192 B, NEVER 9 KiB)
	// and fail closed when maxOutputBytes < 1024 on ulimit path or when no limiter binary is available.
	cmd8193, err := buildZSignCommand(context.Background(), "/bin/true", nil, 8193)
	if err != nil {
		t.Fatalf("buildZSignCommand(8193) failed: %v", err)
	}
	joinedArgs := strings.Join(cmd8193.Args, " ")
	if runtime.GOOS == "darwin" && !strings.Contains(joinedArgs, "ulimit -H -S -f 8 ") {
		t.Fatalf("expected floored ulimit -H -S -f 8 for 8193 B budget, got args: %s", joinedArgs)
	}
	if runtime.GOOS == "darwin" {
		if _, err := buildZSignCommand(context.Background(), "/bin/true", nil, 512); !errors.Is(err, ErrZSignOutputLimitExceeded) {
			t.Fatalf("expected sub-1KiB budget on ulimit path to fail closed with ErrZSignOutputLimitExceeded, got %v", err)
		}
	}
}

func TestValidateXCArchiveDir_RejectsNestedSymlinksAndMultiApps(t *testing.T) {
	// H-03: validateXCArchiveDir must verify the .app bundle itself and its entire subtree.
	tmp := t.TempDir()
	outside := filepath.Join(tmp, "outside.txt")
	_ = os.WriteFile(outside, []byte("secret"), 0o600)

	infoBytes, _ := plist.Marshal(map[string]any{
		"CFBundleExecutable": "Demo",
		"CFBundleIdentifier": "com.example.demo",
	}, plist.BinaryFormat)

	// 1. Clean xcarchive passes.
	cleanArc := filepath.Join(tmp, "Clean.xcarchive")
	cleanApp := filepath.Join(cleanArc, "Products", "Applications", "Demo.app")
	_ = os.MkdirAll(filepath.Join(cleanApp, "Frameworks"), 0o755)
	_ = os.WriteFile(filepath.Join(cleanApp, "Info.plist"), infoBytes, 0o644)
	_ = os.WriteFile(filepath.Join(cleanApp, "Demo"), []byte("bin"), 0o755)
	if err := validateXCArchiveDir(cleanArc); err != nil {
		t.Fatalf("expected clean xcarchive to pass, got %v", err)
	}

	// 2. Symlink nested deep inside .app bundle MUST fail.
	nestedSymArc := filepath.Join(tmp, "NestedSym.xcarchive")
	nestedApp := filepath.Join(nestedSymArc, "Products", "Applications", "Demo.app")
	_ = os.MkdirAll(filepath.Join(nestedApp, "Frameworks"), 0o755)
	_ = os.WriteFile(filepath.Join(nestedApp, "Info.plist"), infoBytes, 0o644)
	if err := os.Symlink(outside, filepath.Join(nestedApp, "Frameworks", "evil.dylib")); err != nil {
		t.Fatal(err)
	}
	if err := validateXCArchiveDir(nestedSymArc); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected nested symlink inside xcarchive .app to be rejected, got %v", err)
	}

	// 3. Symlinked .app bundle itself under Products/Applications MUST fail.
	symAppArc := filepath.Join(tmp, "SymApp.xcarchive")
	_ = os.MkdirAll(filepath.Join(symAppArc, "Products", "Applications"), 0o755)
	if err := os.Symlink(cleanApp, filepath.Join(symAppArc, "Products", "Applications", "Demo.app")); err != nil {
		t.Fatal(err)
	}
	if err := validateXCArchiveDir(symAppArc); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlinked .app under xcarchive to be rejected, got %v", err)
	}

	// 4. Multiple .app bundles under Products/Applications MUST fail.
	multiAppArc := filepath.Join(tmp, "MultiApp.xcarchive")
	for _, n := range []string{"One.app", "Two.app"} {
		d := filepath.Join(multiAppArc, "Products", "Applications", n)
		_ = os.MkdirAll(d, 0o755)
		_ = os.WriteFile(filepath.Join(d, "Info.plist"), infoBytes, 0o644)
	}
	if err := validateXCArchiveDir(multiAppArc); err == nil || !strings.Contains(err.Error(), "multiple") {
		t.Fatalf("expected multiple .app bundles under xcarchive to be rejected, got %v", err)
	}
}

func TestVerifyResignedIPASignature_CryptographicMachOCodeSign(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not available")
	}
	tmp := t.TempDir()

	genCertPair := func(prefix, cn string) (keyPath, certPath string, certDER []byte) {
		keyPath = filepath.Join(tmp, prefix+"-key.pem")
		certPath = filepath.Join(tmp, prefix+"-cert.pem")
		cmd := exec.Command("openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", keyPath, "-out", certPath,
			"-days", "1", "-nodes", "-subj", "/CN="+cn)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("openssl req %s failed: %v (%s)", prefix, err, string(out))
		}
		raw, err := os.ReadFile(certPath)
		if err != nil {
			t.Fatal(err)
		}
		blk, _ := pem.Decode(raw)
		if blk == nil {
			t.Fatalf("failed to decode generated PEM cert %s", certPath)
		}
		return keyPath, certPath, blk.Bytes
	}

	srvKey, srvCert, srvCertDER := genCertPair("srv", "DroplaneServerSigner")
	rogueKey, rogueCert, _ := genCertPair("rogue", "RogueSigner")

	// Use legacy App ID Prefix != TeamIdentifier (Apple QA1879) to test independent validation end-to-end.
	const (
		teamID      = "TEAM998877"
		appIDPrefix = "OLDPRF1234"
		bundleID    = "com.corp.demo"
	)
	provXML, _ := plist.MarshalIndent(map[string]any{
		"Name":                        "QA1879 Legacy Profile",
		"TeamName":                    "Corp Team",
		"TeamIdentifier":              []string{teamID},
		"ApplicationIdentifierPrefix": []string{appIDPrefix},
		"DeveloperCertificates":       [][]byte{srvCertDER},
		"ExpirationDate":              time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC),
		"ProvisionedDevices":          []string{"00008110-ABCDEF12"},
		"Entitlements": map[string]any{
			"application-identifier":              appIDPrefix + ".com.corp.*",
			"com.apple.developer.team-identifier": teamID,
		},
	}, plist.XMLFormat, "  ")
	provBytes := append([]byte("CMS"), provXML...)
	provPath := filepath.Join(tmp, "server.mobileprovision")
	_ = os.WriteFile(provPath, provBytes, 0o600)

	// Export an encrypted .p12 to verify P12 leaf-cert loading path too.
	const p12Pass = "TestVerifyP12Pass!42"
	p12Path := filepath.Join(tmp, "server.p12")
	if out, err := exec.Command("openssl", "pkcs12", "-export", "-inkey", srvKey, "-in", srvCert, "-out", p12Path, "-passout", "pass:"+p12Pass).CombinedOutput(); err != nil {
		t.Fatalf("openssl pkcs12 export failed: %v (%s)", err, string(out))
	}

	cfgPEM := ZSignConfig{
		P12Path:        srvKey,
		CertPath:       srvCert,
		ProvisionPath:  provPath,
		AllowedTeamIDs: []string{teamID},
		TempBaseDir:    tmp,
	}
	cfgP12 := ZSignConfig{
		P12Path:        p12Path,
		P12Password:    p12Pass,
		ProvisionPath:  provPath,
		AllowedTeamIDs: []string{teamID},
		TempBaseDir:    tmp,
	}

	// 1. Valid cryptographically signed Mach-O IPA passes with BOTH PEM config and encrypted .p12 config!
	validIPA := filepath.Join(tmp, "valid.ipa")
	writeSignedTestMachOIPA(t, validIPA, testMachOIPASpec{
		BundleID:     bundleID,
		TeamID:       teamID,
		EntAppID:     appIDPrefix + "." + bundleID,
		EntTeamID:    teamID,
		ProvBytes:    provBytes,
		SignKeyPath:  srvKey,
		SignCertPath: srvCert,
		WorkDir:      tmp,
	})
	if err := VerifyResignedIPASignature(context.Background(), cfgPEM, validIPA, bundleID); err != nil {
		t.Fatalf("expected valid signed Mach-O IPA to pass PEM verify, got: %v", err)
	}
	if err := VerifyResignedIPASignature(context.Background(), cfgP12, validIPA, bundleID); err != nil {
		t.Fatalf("expected valid signed Mach-O IPA to pass P12 verify, got: %v", err)
	}

	// 2. Signed with rogue certificate MUST be rejected!
	rogueIPA := filepath.Join(tmp, "rogue.ipa")
	writeSignedTestMachOIPA(t, rogueIPA, testMachOIPASpec{
		BundleID:     bundleID,
		TeamID:       teamID,
		EntAppID:     appIDPrefix + "." + bundleID,
		EntTeamID:    teamID,
		ProvBytes:    provBytes,
		SignKeyPath:  rogueKey,
		SignCertPath: rogueCert,
		WorkDir:      tmp,
	})
	if err := VerifyResignedIPASignature(context.Background(), cfgPEM, rogueIPA, bundleID); !errors.Is(err, ErrResignVerifyFailed) {
		t.Fatalf("expected rogue-signed IPA to fail ErrResignVerifyFailed, got: %v", err)
	}

	// 3. Wrong App ID Prefix in signed entitlements (Apple QA1879 violation) MUST be rejected!
	wrongPrefixIPA := filepath.Join(tmp, "wrong-prefix.ipa")
	writeSignedTestMachOIPA(t, wrongPrefixIPA, testMachOIPASpec{
		BundleID:     bundleID,
		TeamID:       teamID,
		EntAppID:     teamID + "." + bundleID, // mismatched against profile's OLDPRF1234!
		EntTeamID:    teamID,
		ProvBytes:    provBytes,
		SignKeyPath:  srvKey,
		SignCertPath: srvCert,
		WorkDir:      tmp,
	})
	if err := VerifyResignedIPASignature(context.Background(), cfgPEM, wrongPrefixIPA, bundleID); !errors.Is(err, ErrResignVerifyFailed) {
		t.Fatalf("expected mismatched QA1879 App ID Prefix entitlement to fail, got: %v", err)
	}

	// 4. Tampered executable code page byte after signing MUST be rejected!
	tamperedExecIPA := filepath.Join(tmp, "tampered-exec.ipa")
	writeSignedTestMachOIPA(t, tamperedExecIPA, testMachOIPASpec{
		BundleID:       bundleID,
		TeamID:         teamID,
		EntAppID:       appIDPrefix + "." + bundleID,
		EntTeamID:      teamID,
		ProvBytes:      provBytes,
		SignKeyPath:    srvKey,
		SignCertPath:   srvCert,
		WorkDir:        tmp,
		TamperCodeByte: true,
	})
	if err := VerifyResignedIPASignature(context.Background(), cfgPEM, tamperedExecIPA, bundleID); !errors.Is(err, ErrResignVerifyFailed) {
		t.Fatalf("expected tampered executable code byte to fail, got: %v", err)
	}

	// 5. Stub 3-file IPA (no executable, <plist/> CodeResources) MUST be rejected!
	stubIPA := filepath.Join(tmp, "stub.ipa")
	infoStub, _ := plist.Marshal(map[string]any{
		"CFBundleDisplayName": "SecApp",
		"CFBundleIdentifier":  bundleID,
	}, plist.BinaryFormat)
	writeTestZipFile(t, stubIPA, map[string][]byte{
		"Payload/SecApp.app/Info.plist":                   infoStub,
		"Payload/SecApp.app/embedded.mobileprovision":     provBytes,
		"Payload/SecApp.app/_CodeSignature/CodeResources": []byte("<plist/>"),
	})
	if err := VerifyResignedIPASignature(context.Background(), cfgPEM, stubIPA, bundleID); !errors.Is(err, ErrResignVerifyFailed) {
		t.Fatalf("expected stub 3-file IPA to fail, got: %v", err)
	}

	// 6. Apple TN3126: codeLimit < sigDataOff (unhashed gap between codeLimit and LC_CODE_SIGNATURE) MUST be rejected!
	shortLimitIPA := filepath.Join(tmp, "short-limit.ipa")
	writeSignedTestMachOIPA(t, shortLimitIPA, testMachOIPASpec{
		BundleID:          bundleID,
		TeamID:            teamID,
		EntAppID:          appIDPrefix + "." + bundleID,
		EntTeamID:         teamID,
		ProvBytes:         provBytes,
		SignKeyPath:       srvKey,
		SignCertPath:      srvCert,
		WorkDir:           tmp,
		CodeLimitOverride: 2048, // < sigDataOff (4096)
	})
	if err := VerifyResignedIPASignature(context.Background(), cfgPEM, shortLimitIPA, bundleID); !errors.Is(err, ErrResignVerifyFailed) {
		t.Fatalf("expected codeLimit < sigDataOff to fail TN3126 coverage check, got: %v", err)
	}

	// 7. Non-zero unhashed bytes in LC_CODE_SIGNATURE slack space or trailing past sigDataOff+sigDataSize MUST be rejected!
	slackIPA := filepath.Join(tmp, "slack.ipa")
	writeSignedTestMachOIPA(t, slackIPA, testMachOIPASpec{
		BundleID:         bundleID,
		TeamID:           teamID,
		EntAppID:         appIDPrefix + "." + bundleID,
		EntTeamID:        teamID,
		ProvBytes:        provBytes,
		SignKeyPath:      srvKey,
		SignCertPath:     srvCert,
		WorkDir:          tmp,
		NonZeroSlackByte: true,
	})
	if err := VerifyResignedIPASignature(context.Background(), cfgPEM, slackIPA, bundleID); !errors.Is(err, ErrResignVerifyFailed) {
		t.Fatalf("expected non-zero LC_CODE_SIGNATURE slack byte to be rejected, got: %v", err)
	}

	trailingIPA := filepath.Join(tmp, "trailing.ipa")
	writeSignedTestMachOIPA(t, trailingIPA, testMachOIPASpec{
		BundleID:      bundleID,
		TeamID:        teamID,
		EntAppID:      appIDPrefix + "." + bundleID,
		EntTeamID:     teamID,
		ProvBytes:     provBytes,
		SignKeyPath:   srvKey,
		SignCertPath:  srvCert,
		WorkDir:       tmp,
		TrailingBytes: []byte{0x90, 0x90, 0x90, 0x90},
	})
	if err := VerifyResignedIPASignature(context.Background(), cfgPEM, trailingIPA, bundleID); !errors.Is(err, ErrResignVerifyFailed) {
		t.Fatalf("expected non-zero trailing bytes past LC_CODE_SIGNATURE to be rejected, got: %v", err)
	}

	// 8. Multi-architecture Fat (Universal) Mach-O (arm64 + x86_64) with multi-page code (3 pages = 10,000 B)
	// passes when BOTH slices are validly signed, and FAILS if slice #2 is tampered while slice #1 stays valid!
	fatValidIPA := filepath.Join(tmp, "fat-valid.ipa")
	writeSignedTestMachOIPA(t, fatValidIPA, testMachOIPASpec{
		BundleID:     bundleID,
		TeamID:       teamID,
		EntAppID:     appIDPrefix + "." + bundleID,
		EntTeamID:    teamID,
		ProvBytes:    provBytes,
		SignKeyPath:  srvKey,
		SignCertPath: srvCert,
		WorkDir:      tmp,
		MultiPage:    true,
		FatUniversal: true,
	})
	if err := VerifyResignedIPASignature(context.Background(), cfgPEM, fatValidIPA, bundleID); err != nil {
		t.Fatalf("expected valid multi-arch multi-page Fat Mach-O IPA to pass, got: %v", err)
	}

	fatTamperedSecondSliceIPA := filepath.Join(tmp, "fat-bad-slice2.ipa")
	writeSignedTestMachOIPA(t, fatTamperedSecondSliceIPA, testMachOIPASpec{
		BundleID:           bundleID,
		TeamID:             teamID,
		EntAppID:           appIDPrefix + "." + bundleID,
		EntTeamID:          teamID,
		ProvBytes:          provBytes,
		SignKeyPath:        srvKey,
		SignCertPath:       srvCert,
		WorkDir:            tmp,
		MultiPage:          true,
		FatUniversal:       true,
		TamperSecondFatArc: true,
	})
	if err := VerifyResignedIPASignature(context.Background(), cfgPEM, fatTamperedSecondSliceIPA, bundleID); !errors.Is(err, ErrResignVerifyFailed) {
		t.Fatalf("expected tampered 2nd slice in Fat Mach-O IPA to be rejected, got: %v", err)
	}

	// 9. B-03: MaxVerifyWorkBytes enforces bounded scratch workspace BEFORE P12 leaf extraction & CMS verify.
	tinyVerifyCfg := cfgP12
	tinyVerifyCfg.MaxVerifyWorkBytes = 1024 // < 32 KiB minimum -> fails BEFORE invoking openssl pkcs12!
	if err := VerifyResignedIPASignature(context.Background(), tinyVerifyCfg, validIPA, bundleID); !errors.Is(err, ErrResignVerifyFailed) {
		t.Fatalf("expected tiny MaxVerifyWorkBytes on P12 config to reject before writing scratch files, got: %v", err)
	}
	boundedP12Cfg := cfgP12
	boundedP12Cfg.MaxVerifyWorkBytes = 128 << 10
	if err := VerifyResignedIPASignature(context.Background(), boundedP12Cfg, validIPA, bundleID); err != nil {
		t.Fatalf("expected bounded 128 KiB P12 verify workspace to succeed cleanly, got: %v", err)
	}
	// Multi-arch Fat verification under tight 32 KiB scratch cap succeeds with zero slice-to-slice overlap.
	tightFatCfg := cfgPEM
	tightFatCfg.MaxVerifyWorkBytes = 32 << 10
	if err := VerifyResignedIPASignature(context.Background(), tightFatCfg, fatValidIPA, bundleID); err != nil {
		t.Fatalf("expected multi-arch Fat Mach-O verification under tight 32 KiB scratch cap to pass, got: %v", err)
	}

	// 10. B-01 / Apple TN3126: Missing __LINKEDIT, duplicate __LINKEDIT, and uint64 segment Offset+Filesz overflow MUST be rejected!
	noLinkeditIPA := filepath.Join(tmp, "no-linkedit.ipa")
	writeSignedTestMachOIPA(t, noLinkeditIPA, testMachOIPASpec{
		BundleID:     bundleID,
		TeamID:       teamID,
		EntAppID:     appIDPrefix + "." + bundleID,
		EntTeamID:    teamID,
		ProvBytes:    provBytes,
		SignKeyPath:  srvKey,
		SignCertPath: srvCert,
		WorkDir:      tmp,
		OmitLinkedit: true,
	})
	if err := VerifyResignedIPASignature(context.Background(), cfgPEM, noLinkeditIPA, bundleID); !errors.Is(err, ErrResignVerifyFailed) {
		t.Fatalf("expected Mach-O missing __LINKEDIT segment to be rejected, got: %v", err)
	}

	dupLinkeditIPA := filepath.Join(tmp, "dup-linkedit.ipa")
	writeSignedTestMachOIPA(t, dupLinkeditIPA, testMachOIPASpec{
		BundleID:          bundleID,
		TeamID:            teamID,
		EntAppID:          appIDPrefix + "." + bundleID,
		EntTeamID:         teamID,
		ProvBytes:         provBytes,
		SignKeyPath:       srvKey,
		SignCertPath:      srvCert,
		WorkDir:           tmp,
		DuplicateLinkedit: true,
	})
	if err := VerifyResignedIPASignature(context.Background(), cfgPEM, dupLinkeditIPA, bundleID); !errors.Is(err, ErrResignVerifyFailed) {
		t.Fatalf("expected Mach-O with duplicate __LINKEDIT segment to be rejected, got: %v", err)
	}

	overflowSegIPA := filepath.Join(tmp, "overflow-seg.ipa")
	writeSignedTestMachOIPA(t, overflowSegIPA, testMachOIPASpec{
		BundleID:        bundleID,
		TeamID:          teamID,
		EntAppID:        appIDPrefix + "." + bundleID,
		EntTeamID:       teamID,
		ProvBytes:       provBytes,
		SignKeyPath:     srvKey,
		SignCertPath:    srvCert,
		WorkDir:         tmp,
		OverflowSegment: true,
	})
	if err := VerifyResignedIPASignature(context.Background(), cfgPEM, overflowSegIPA, bundleID); !errors.Is(err, ErrResignVerifyFailed) {
		t.Fatalf("expected Mach-O segment with uint64 Offset+Filesz overflow to be rejected, got: %v", err)
	}
}

type testMachOIPASpec struct {
	BundleID           string
	TeamID             string
	EntAppID           string
	EntTeamID          string
	ProvBytes          []byte
	SignKeyPath        string
	SignCertPath       string
	WorkDir            string
	TamperCodeByte     bool
	CodeLimitOverride  uint32
	NonZeroSlackByte   bool
	TrailingBytes      []byte
	MultiPage          bool
	FatUniversal       bool
	TamperSecondFatArc bool
	OmitLinkedit       bool
	DuplicateLinkedit  bool
	OverflowSegment    bool
}

func writeSignedTestMachOIPA(t *testing.T, outPath string, spec testMachOIPASpec) {
	t.Helper()
	infoBytes, err := plist.Marshal(map[string]any{
		"CFBundleDisplayName":        "SecApp",
		"CFBundleIdentifier":         spec.BundleID,
		"CFBundleExecutable":         "SecApp",
		"CFBundleShortVersionString": "1.0.0",
		"CFBundleVersion":            "1",
	}, plist.BinaryFormat)
	if err != nil {
		t.Fatal(err)
	}
	codeResBytes, err := plist.MarshalIndent(map[string]any{
		"files": map[string]any{},
		"rules": map[string]any{"^.*": true},
	}, plist.XMLFormat, "  ")
	if err != nil {
		t.Fatal(err)
	}
	entXML, err := plist.MarshalIndent(map[string]any{
		"application-identifier":              spec.EntAppID,
		"com.apple.developer.team-identifier": spec.EntTeamID,
	}, plist.XMLFormat, "  ")
	if err != nil {
		t.Fatal(err)
	}
	entBlob := make([]byte, 8+len(entXML))
	binary.BigEndian.PutUint32(entBlob[0:4], csMagicEntitlements)
	binary.BigEndian.PutUint32(entBlob[4:8], uint32(len(entBlob)))
	copy(entBlob[8:], entXML)

	buildSignedSlice := func(cpuType uint32, tamperSlice bool) []byte {
		const (
			pageSize      = 4096
			fixedDataSize = 8192
		)
		sigDataOff := uint32(4096)
		if spec.MultiPage {
			sigDataOff = 10000 // spans 3 pages: [0..4096), [4096..8192), [8192..10000)
		}
		codeLimit := sigDataOff
		if spec.CodeLimitOverride > 0 {
			codeLimit = spec.CodeLimitOverride
		}
		machoCode := make([]byte, sigDataOff)
		// mach_header_64 (little-endian) with LC_SEGMENT_64 load commands + LC_CODE_SIGNATURE.
		const (
			lcSegment64Size = 72
			lcCodeSigSize   = 16
		)
		writeSeg := func(dst []byte, name string, vmaddr, vmsz, fileoff, filesz uint64) {
			binary.LittleEndian.PutUint32(dst[0:4], 0x19) // LC_SEGMENT_64
			binary.LittleEndian.PutUint32(dst[4:8], lcSegment64Size)
			copy(dst[8:24], name)
			binary.LittleEndian.PutUint64(dst[24:32], vmaddr)
			binary.LittleEndian.PutUint64(dst[32:40], vmsz)
			binary.LittleEndian.PutUint64(dst[40:48], fileoff)
			binary.LittleEndian.PutUint64(dst[48:56], filesz)
		}
		cmdOff := 32
		ncmds := uint32(0)
		// Segment 0: __TEXT (or uint64-overflowing segment when OverflowSegment is set).
		if spec.OverflowSegment {
			writeSeg(machoCode[cmdOff:cmdOff+lcSegment64Size], "__DATA", 0x100000000, 0x2000, 0xfffffffffffff000, 0x2000)
		} else {
			writeSeg(machoCode[cmdOff:cmdOff+lcSegment64Size], "__TEXT", 0x100000000, uint64(sigDataOff), 0, uint64(sigDataOff))
		}
		cmdOff += lcSegment64Size
		ncmds++
		// Segment 1: __LINKEDIT (unless OmitLinkedit is set).
		if !spec.OmitLinkedit {
			writeSeg(machoCode[cmdOff:cmdOff+lcSegment64Size], "__LINKEDIT", 0x100010000, fixedDataSize, uint64(sigDataOff), fixedDataSize)
			cmdOff += lcSegment64Size
			ncmds++
			if spec.DuplicateLinkedit {
				writeSeg(machoCode[cmdOff:cmdOff+lcSegment64Size], "__LINKEDIT", 0x100020000, fixedDataSize, uint64(sigDataOff), fixedDataSize)
				cmdOff += lcSegment64Size
				ncmds++
			}
		}
		// Final load cmd: LC_CODE_SIGNATURE
		csCmd := machoCode[cmdOff : cmdOff+lcCodeSigSize]
		binary.LittleEndian.PutUint32(csCmd[0:4], lcCodeSignature)
		binary.LittleEndian.PutUint32(csCmd[4:8], lcCodeSigSize)
		binary.LittleEndian.PutUint32(csCmd[8:12], sigDataOff)
		binary.LittleEndian.PutUint32(csCmd[12:16], fixedDataSize)
		cmdOff += lcCodeSigSize
		ncmds++

		sizeOfCmds := uint32(cmdOff - 32)
		binary.LittleEndian.PutUint32(machoCode[0:4], 0xfeedfacf) // MH_MAGIC_64
		binary.LittleEndian.PutUint32(machoCode[4:8], cpuType)
		binary.LittleEndian.PutUint32(machoCode[8:12], 0)
		binary.LittleEndian.PutUint32(machoCode[12:16], 2) // MH_EXECUTE
		binary.LittleEndian.PutUint32(machoCode[16:20], ncmds)
		binary.LittleEndian.PutUint32(machoCode[20:24], sizeOfCmds)

		for i := 512; i < int(sigDataOff); i++ {
			machoCode[i] = byte((i * 31) ^ int(cpuType&0xff))
		}

		identBytes := append([]byte(spec.BundleID), 0)
		teamBytes := append([]byte(spec.TeamID), 0)
		const (
			cdHeaderLen   = 52
			nSpecialSlots = 5
			hashSize      = 32
		)
		nCodeSlots := (codeLimit + pageSize - 1) / pageSize
		identOff := uint32(cdHeaderLen)
		teamOff := identOff + uint32(len(identBytes))
		hashStart := teamOff + uint32(len(teamBytes))
		hashOff := hashStart + nSpecialSlots*hashSize
		cdLen := hashOff + nCodeSlots*hashSize

		cd := make([]byte, cdLen)
		binary.BigEndian.PutUint32(cd[0:4], csMagicCodeDirectory)
		binary.BigEndian.PutUint32(cd[4:8], cdLen)
		binary.BigEndian.PutUint32(cd[8:12], 0x20400)
		binary.BigEndian.PutUint32(cd[16:20], hashOff)
		binary.BigEndian.PutUint32(cd[20:24], identOff)
		binary.BigEndian.PutUint32(cd[24:28], nSpecialSlots)
		binary.BigEndian.PutUint32(cd[28:32], nCodeSlots)
		binary.BigEndian.PutUint32(cd[32:36], codeLimit)
		cd[36] = hashSize
		cd[37] = csHashTypeSHA256
		cd[39] = 12 // 2^12 = 4096-byte page
		binary.BigEndian.PutUint32(cd[48:52], teamOff)
		copy(cd[identOff:], identBytes)
		copy(cd[teamOff:], teamBytes)

		infoHash := sha256.Sum256(infoBytes)
		resHash := sha256.Sum256(codeResBytes)
		entHash := sha256.Sum256(entBlob)
		copy(cd[hashOff-1*hashSize:hashOff], infoHash[:])
		copy(cd[hashOff-3*hashSize:hashOff-2*hashSize], resHash[:])
		copy(cd[hashOff-5*hashSize:hashOff-4*hashSize], entHash[:])
		for i := uint32(0); i < nCodeSlots; i++ {
			start := i * pageSize
			end := start + pageSize
			if end > codeLimit {
				end = codeLimit
			}
			ph := sha256.Sum256(machoCode[start:end])
			copy(cd[hashOff+i*hashSize:hashOff+(i+1)*hashSize], ph[:])
		}

		cdTmp := filepath.Join(spec.WorkDir, "cd-sign.bin")
		sigTmp := filepath.Join(spec.WorkDir, "cd-sign.der")
		_ = os.WriteFile(cdTmp, cd, 0o600)
		cmd := exec.Command("openssl", "cms", "-sign", "-binary", "-in", cdTmp, "-signer", spec.SignCertPath, "-inkey", spec.SignKeyPath, "-outform", "DER", "-out", sigTmp, "-nosmimecap")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("openssl cms -sign failed: %v (%s)", err, string(out))
		}
		cmsDER, err := os.ReadFile(sigTmp)
		if err != nil {
			t.Fatal(err)
		}
		sigBlob := make([]byte, 8+len(cmsDER))
		binary.BigEndian.PutUint32(sigBlob[0:4], csMagicBlobWrapper)
		binary.BigEndian.PutUint32(sigBlob[4:8], uint32(len(sigBlob)))
		copy(sigBlob[8:], cmsDER)

		const sbHeaderLen = 12 + 3*8
		cdOff := uint32(sbHeaderLen)
		entOff := cdOff + uint32(len(cd))
		sigOff := entOff + uint32(len(entBlob))
		sbLen := sigOff + uint32(len(sigBlob))
		if sbLen > fixedDataSize {
			t.Fatalf("SuperBlob %d exceeded fixedDataSize %d", sbLen, fixedDataSize)
		}
		sb := make([]byte, sbLen)
		binary.BigEndian.PutUint32(sb[0:4], csMagicEmbeddedSignature)
		binary.BigEndian.PutUint32(sb[4:8], sbLen)
		binary.BigEndian.PutUint32(sb[8:12], 3)
		binary.BigEndian.PutUint32(sb[12:16], csSlotCodeDirectory)
		binary.BigEndian.PutUint32(sb[16:20], cdOff)
		binary.BigEndian.PutUint32(sb[20:24], csSlotEntitlements)
		binary.BigEndian.PutUint32(sb[24:28], entOff)
		binary.BigEndian.PutUint32(sb[28:32], csSlotSignature)
		binary.BigEndian.PutUint32(sb[32:36], sigOff)
		copy(sb[cdOff:], cd)
		copy(sb[entOff:], entBlob)
		copy(sb[sigOff:], sigBlob)

		fullSlice := make([]byte, int(sigDataOff)+fixedDataSize)
		copy(fullSlice[:sigDataOff], machoCode)
		copy(fullSlice[sigDataOff:], sb)
		if spec.NonZeroSlackByte {
			fullSlice[len(fullSlice)-1] = 0xAA
		}
		if len(spec.TrailingBytes) > 0 {
			fullSlice = append(fullSlice, spec.TrailingBytes...)
		}
		if tamperSlice {
			fullSlice[sigDataOff-17] ^= 0xFF
		}
		return fullSlice
	}

	var execBytes []byte
	if spec.FatUniversal {
		arm64Slice := buildSignedSlice(0x0100000c, spec.TamperCodeByte)
		amd64Slice := buildSignedSlice(0x01000007, spec.TamperSecondFatArc)
		const off1 = uint32(4096)
		off2 := ((off1 + uint32(len(arm64Slice)) + 4095) / 4096) * 4096
		total := int(off2) + len(amd64Slice)
		fat := make([]byte, total)
		binary.BigEndian.PutUint32(fat[0:4], 0xcafebabe)
		binary.BigEndian.PutUint32(fat[4:8], 2)
		binary.BigEndian.PutUint32(fat[8:12], 0x0100000c)
		binary.BigEndian.PutUint32(fat[12:16], 0)
		binary.BigEndian.PutUint32(fat[16:20], off1)
		binary.BigEndian.PutUint32(fat[20:24], uint32(len(arm64Slice)))
		binary.BigEndian.PutUint32(fat[24:28], 12)
		binary.BigEndian.PutUint32(fat[28:32], 0x01000007)
		binary.BigEndian.PutUint32(fat[32:36], 3)
		binary.BigEndian.PutUint32(fat[36:40], off2)
		binary.BigEndian.PutUint32(fat[40:44], uint32(len(amd64Slice)))
		binary.BigEndian.PutUint32(fat[44:48], 12)
		copy(fat[off1:], arm64Slice)
		copy(fat[off2:], amd64Slice)
		execBytes = fat
	} else {
		execBytes = buildSignedSlice(0x0100000c, spec.TamperCodeByte)
	}

	writeTestZipFile(t, outPath, map[string][]byte{
		"Payload/SecApp.app/Info.plist":                   infoBytes,
		"Payload/SecApp.app/SecApp":                       execBytes,
		"Payload/SecApp.app/embedded.mobileprovision":     spec.ProvBytes,
		"Payload/SecApp.app/_CodeSignature/CodeResources": codeResBytes,
	})
}

func writeTestZipFile(t *testing.T, outPath string, files map[string][]byte) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outPath, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}
