package signer

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"howett.net/plist"
)

// These fixtures model the profile and CodeResources markers inspected by
// PrepareAdHocIPA. No Apple signing identity or network access is needed.
func TestPrepareAdHocIPA(t *testing.T) {
	t.Parallel()
	info, err := plist.Marshal(map[string]string{
		"CFBundleDisplayName":        "Demo",
		"CFBundleIdentifier":         "com.example.demo",
		"CFBundleShortVersionString": "1.2",
		"CFBundleVersion":            "17",
	}, plist.BinaryFormat)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name                    string
		profile                 map[string]any
		marker, force           bool
		wantSignType, wantError string
	}{
		{"ad-hoc", map[string]any{"ProvisionedDevices": []string{"device"}}, true, false, "ad-hoc", ""},
		{"enterprise", map[string]any{"ProvisionsAllDevices": true}, true, false, "enterprise", ""},
		{"no profile", nil, true, false, "", `sign_type="unsigned"`},
		{"no signature marker", map[string]any{"ProvisionedDevices": []string{"device"}}, false, false, "", "missing _CodeSignature"},
		{"development", map[string]any{"ProvisionedDevices": []string{"device"}, "Entitlements": map[string]bool{"get-task-allow": true}}, true, false, "", `sign_type="development"`},
		{"force local signing", map[string]any{"ProvisionedDevices": []string{"device"}}, true, true, "", "--sign-identity"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "Demo.IPA")
			const prefix = "Payload/Demo.app/"
			files := map[string][]byte{prefix + "Info.plist": info}
			if tc.profile != nil {
				xml, err := plist.Marshal(tc.profile, plist.XMLFormat)
				if err != nil {
					t.Fatal(err)
				}
				files[prefix+"embedded.mobileprovision"] = xml
			}
			if tc.marker {
				files[prefix+"_CodeSignature/CodeResources"] = []byte("<plist/>")
			}
			writeTestZipFile(t, path, files)
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			got, err := PrepareAdHocIPA(t.Context(), path, IOSOptions{ForceResign: tc.force})
			wantErr := tc.wantError
			if tc.force && runtime.GOOS != "darwin" {
				wantErr = "--resign-remote requires an exported .ipa"
			}
			if wantErr != "" {
				if err == nil || got != nil || !strings.Contains(err.Error(), wantErr) {
					t.Fatalf("expected %q, got %+v, %v", wantErr, got, err)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				want := PreparedArtifact{Path: path, AppName: "Demo", BundleID: "com.example.demo", Version: "1.2", BuildNumber: "17", SignType: tc.wantSignType}
				if *got != want {
					t.Fatalf("unexpected prepared artifact %+v", got)
				}
				got.Cleanup()
			}
			if after, err := os.ReadFile(path); err != nil || !bytes.Equal(before, after) {
				t.Fatalf("input changed or removed: %v", err)
			}
		})
	}
	t.Run("invalid archive", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "empty.ipa")
		writeTestZipFile(t, path, nil)
		if _, err := PrepareAdHocIPA(t.Context(), path, IOSOptions{}); err == nil || !strings.Contains(err.Error(), "Info.plist not found") {
			t.Fatalf("expected invalid IPA error, got %v", err)
		}
	})
}
