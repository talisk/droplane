//go:build androidsdk

package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/talisk/droplane/internal/model"
)

// TestAndroidSDKPublication uses an ephemeral signing identity, never the
// developer's keystore. The SDK tools are only needed for this integration test.
func TestAndroidSDKPublication(t *testing.T) {
	dir := t.TempDir()
	run := func(tool string, args ...string) {
		t.Helper()
		cmd := exec.Command(tool, args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", tool, err, out)
		}
	}
	read := func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	manifest := `<manifest xmlns:android="http://schemas.android.com/apk/res/android"
        package="dev.droplane.fixture" android:versionCode="7" android:versionName="1.2">
        <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34"/>
        <application android:hasCode="false" android:label="Droplane test"/>
    </manifest>`
	if err := os.WriteFile(filepath.Join(dir, "AndroidManifest.xml"), []byte(manifest), 0600); err != nil {
		t.Fatal(err)
	}
	run("aapt2", "link", "--manifest", "AndroidManifest.xml", "-I", os.Getenv("ANDROID_JAR"), "-o", "unsigned.apk")
	run("keytool", "-genkeypair", "-keystore", "test.p12", "-alias", "fixture", "-storepass", "temporary", "-keyalg", "RSA", "-keysize", "2048", "-dname", "CN=Droplane Test", "-validity", "1")
	run("keytool", "-exportcert", "-keystore", "test.p12", "-alias", "fixture", "-storepass", "temporary", "-file", "cert.der")
	run("apksigner", "sign", "--ks", "test.p12", "--ks-pass", "pass:temporary", "--out", "signed.apk", "unsigned.apk")
	cert := sha256.Sum256(read("cert.der"))
	pin := hex.EncodeToString(cert[:])
	for _, tt := range []struct {
		name, apk, pin string
		status         int
	}{
		{"trusted", "signed.apk", pin, http.StatusCreated},
		{"untrusted", "signed.apk", strings.Repeat("0", 64), http.StatusForbidden},
		{"unsigned", "unsigned.apk", pin, http.StatusBadRequest},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s, _ := newTestServer(t, func(c *Config) {
				c.APKRequireVerified = true
				c.APKAllowedSignerSHA256 = []string{tt.pin}
			})
			rec := multipartUpload(t, s, s.cfg.AdminToken, map[string]string{"app": "sdk", "kind": "android", "silent": "true"}, tt.apk, read(tt.apk))
			if rec.Code != tt.status {
				t.Fatalf("got %d: %s", rec.Code, rec.Body.String())
			}
			if tt.status != http.StatusCreated {
				return
			}
			var resp model.ReleaseResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatal(err)
			}
			if !resp.Meta.SignVerified || resp.BundleID != "dev.droplane.fixture" || resp.Version != "1.2" || resp.BuildNumber != "7" {
				t.Fatalf("unexpected parsed metadata: %+v", resp.Meta)
			}
		})
	}
}
