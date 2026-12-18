package signer

import (
	"archive/zip"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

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
