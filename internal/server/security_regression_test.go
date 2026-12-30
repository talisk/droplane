package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"howett.net/plist"

	"github.com/talisk/droplane/internal/auth"
	"github.com/talisk/droplane/internal/model"
	"github.com/talisk/droplane/internal/signer"
	"github.com/talisk/droplane/internal/store"
)

func extractCSRFToken(t *testing.T, htmlBody string) string {
	t.Helper()
	re := regexp.MustCompile(`name="_csrf"\s+value="([^"]+)"`)
	m := re.FindStringSubmatch(htmlBody)
	if len(m) < 2 {
		t.Fatalf("_csrf token not found in HTML")
	}
	return m[1]
}

func makeSignedAdHocIPA(t *testing.T, bundleID string) []byte {
	t.Helper()
	infoBytes, err := plist.Marshal(map[string]any{
		"CFBundleDisplayName":        "SecApp",
		"CFBundleIdentifier":         bundleID,
		"CFBundleShortVersionString": "1.0.0",
		"CFBundleVersion":            "1",
	}, plist.BinaryFormat)
	if err != nil {
		t.Fatal(err)
	}
	provXML, err := plist.MarshalIndent(map[string]any{
		"Name":               "Sec AdHoc",
		"TeamName":           "Sec Team",
		"ExpirationDate":     time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC),
		"ProvisionedDevices": []string{"00008110-ABCDEF12"},
		"Entitlements": map[string]any{
			"application-identifier": "TEAM123456." + bundleID,
		},
	}, plist.XMLFormat, "  ")
	if err != nil {
		t.Fatal(err)
	}
	return makeZipBytes(t, map[string][]byte{
		"Payload/SecApp.app/Info.plist":                   infoBytes,
		"Payload/SecApp.app/embedded.mobileprovision":     append([]byte("CMS"), provXML...),
		"Payload/SecApp.app/_CodeSignature/CodeResources": []byte("<plist/>"),
	})
}

func TestSecurity_H01_MainDomainWebPreviewDisabledAndSingleDomainSandboxed(t *testing.T) {
	// 1. When PreviewDomain is configured, main-domain /w/{token}* MUST return 404 (including assets & SPA routes).
	srv, _ := newTestServer(t, nil)
	zipData := makeZipBytes(t, map[string][]byte{
		"index.html":    []byte("<html><script>fetch('/admin')</script></html>"),
		"assets/app.js": []byte("console.log('x')"),
	})
	rec := multipartUpload(t, srv, "admin-secret-token-0123456789", map[string]string{
		"app": "websec", "kind": "web", "silent": "true",
	}, "site.zip", zipData)
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload failed: %d %s", rec.Code, rec.Body.String())
	}
	var rel model.ReleaseResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &rel)

	for _, path := range []string{
		"/w/" + rel.Token,
		"/w/" + rel.Token + "/",
		"/w/" + rel.Token + "/assets/app.js",
		"/w/" + rel.Token + "/spa/deep-route",
	} {
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			if method == http.MethodHead && path == "/w/"+rel.Token {
				continue
			}
			req := httptest.NewRequest(method, "https://drop.example.com"+path, nil)
			req.Host = "drop.example.com"
			rr := httptest.NewRecorder()
			srv.ServeHTTP(rr, req)
			if rr.Code != http.StatusNotFound {
				t.Fatalf("expected 404 on main-domain preview %s %s when PreviewDomain is set, got %d", method, path, rr.Code)
			}
		}
	}

	// Subdomain preview still works.
	subReq := httptest.NewRequest(http.MethodGet, "https://"+rel.Token+".p.example.com/", nil)
	subReq.Host = rel.Token + ".p.example.com"
	subRec := httptest.NewRecorder()
	srv.ServeHTTP(subRec, subReq)
	if subRec.Code != http.StatusOK {
		t.Fatalf("expected subdomain preview 200, got %d", subRec.Code)
	}

	// 2. Single-domain mode (PreviewDomain == "") MUST isolate index, assets, and SPA fallback in an opaque sandbox origin.
	singleSrv, _ := newTestServer(t, func(c *Config) {
		c.PreviewDomain = ""
	})
	rec2 := multipartUpload(t, singleSrv, "admin-secret-token-0123456789", map[string]string{
		"app": "websec", "kind": "web", "silent": "true",
	}, "site.zip", zipData)
	if rec2.Code != http.StatusCreated {
		t.Fatalf("single-domain upload failed: %d", rec2.Code)
	}
	var rel2 model.ReleaseResponse
	_ = json.Unmarshal(rec2.Body.Bytes(), &rel2)

	for _, p := range []string{"/w/" + rel2.Token + "/", "/w/" + rel2.Token + "/assets/app.js", "/w/" + rel2.Token + "/spa/deep"} {
		wReq := httptest.NewRequest(http.MethodGet, "https://drop.example.com"+p, nil)
		wReq.Host = "drop.example.com"
		wRec := httptest.NewRecorder()
		singleSrv.ServeHTTP(wRec, wReq)
		if wRec.Code != http.StatusOK {
			t.Fatalf("expected single-domain preview 200 for %s, got %d", p, wRec.Code)
		}
		csp := wRec.Header().Get("Content-Security-Policy")
		if !strings.Contains(csp, "sandbox") || strings.Contains(csp, "allow-same-origin") {
			t.Fatalf("expected opaque CSP sandbox without allow-same-origin on %s, got %q", p, csp)
		}
	}
}

func TestSecurity_H02_ResignAuthorizationAndScope(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl required for cryptographic Mach-O resign verification test")
	}
	tmp := t.TempDir()
	zsignCalls := filepath.Join(tmp, "calls.log")
	zsignOutputFile := filepath.Join(tmp, "prepared-output.ipa")
	mockZSign := filepath.Join(tmp, "mock-zsign.sh")
	script := `#!/bin/sh
echo "CALLED:$*" >> "` + zsignCalls + `"
OUT=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) OUT="$2"; shift 2 ;;
    -k|-c|-m|-b|-n|-z|-t) shift 2 ;;
    *) IN="$1"; shift ;;
  esac
done
if [ -f "` + zsignOutputFile + `" ]; then
  cp "` + zsignOutputFile + `" "$OUT"
else
  cp "$IN" "$OUT"
fi
`
	if err := os.WriteFile(mockZSign, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	genKeyCert := func(prefix, cn string) (keyPath, certPath string, certDER []byte) {
		keyPath = filepath.Join(tmp, prefix+"-key.pem")
		certPath = filepath.Join(tmp, prefix+"-cert.pem")
		if out, err := exec.Command("openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", keyPath, "-out", certPath,
			"-days", "1", "-nodes", "-subj", "/CN="+cn).CombinedOutput(); err != nil {
			t.Fatalf("openssl req %s failed: %v (%s)", prefix, err, string(out))
		}
		raw, err := os.ReadFile(certPath)
		if err != nil {
			t.Fatal(err)
		}
		blk, _ := pem.Decode(raw)
		if blk == nil {
			t.Fatalf("failed to decode PEM cert %s", certPath)
		}
		return keyPath, certPath, blk.Bytes
	}

	srvKeyPath, srvCertPath, srvCertDER := genKeyCert("srv", "AllowedServerSigner")
	rogueKeyPath, rogueCertPath, _ := genKeyCert("rogue", "RogueSigner")

	provXML, _ := plist.MarshalIndent(map[string]any{
		"Name":                        "Allowed Profile",
		"TeamName":                    "Allowed Team",
		"TeamIdentifier":              []string{"TEAM123456"},
		"ApplicationIdentifierPrefix": []string{"TEAM123456"},
		"DeveloperCertificates":       [][]byte{srvCertDER},
		"ExpirationDate":              time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC),
		"ProvisionedDevices":          []string{"00008110-ABCDEF12"},
		"Entitlements": map[string]any{
			"application-identifier":              "TEAM123456.com.corp.*",
			"com.apple.developer.team-identifier": "TEAM123456",
		},
	}, plist.XMLFormat, "  ")
	serverProvBytes := append([]byte("CMS"), provXML...)
	provPath := filepath.Join(tmp, "srv.mobileprovision")
	_ = os.WriteFile(provPath, serverProvBytes, 0o600)

	const (
		uploadTok = "upload-only-token-0123456789"
		signTok   = "sign-scoped-token-0123456789"
	)

	t.Setenv("DROPLANE_ZSIGN_REQUIRE_SIGN_TOKEN", "true")
	srv, _ := newTestServer(t, func(c *Config) {
		c.UploadTokens = []string{uploadTok}
		c.SignTokens = []string{"corpapp:" + signTok}
		c.RequireSignToken = DefaultConfig().RequireSignToken
		c.ZSign = signer.ZSignConfig{
			BinaryPath:       mockZSign,
			P12Path:          srvKeyPath,
			CertPath:         srvCertPath,
			ProvisionPath:    provPath,
			AllowedApps:      []string{"corpapp"},
			AllowedBundleIDs: []string{"com.corp.*"},
			AllowedTeamIDs:   []string{"TEAM123456"},
			AllowedAppBundles: map[string][]string{
				"corpapp": {"com.corp.demo"},
			},
		}
	})

	makeStubIPAWithProfile := func(bundleID string, prov []byte) []byte {
		infoBytes, _ := plist.Marshal(map[string]any{
			"CFBundleDisplayName":        "SecApp",
			"CFBundleIdentifier":         bundleID,
			"CFBundleShortVersionString": "1.0.0",
			"CFBundleVersion":            "1",
		}, plist.BinaryFormat)
		return makeZipBytes(t, map[string][]byte{
			"Payload/SecApp.app/Info.plist":                   infoBytes,
			"Payload/SecApp.app/embedded.mobileprovision":     prov,
			"Payload/SecApp.app/_CodeSignature/CodeResources": []byte("<plist/>"),
		})
	}

	makeSignedMachOIPA := func(bundleID, teamID, entAppID, keyFile, certFile string, prov []byte) []byte {
		infoBytes, _ := plist.Marshal(map[string]any{
			"CFBundleDisplayName":        "SecApp",
			"CFBundleIdentifier":         bundleID,
			"CFBundleExecutable":         "SecApp",
			"CFBundleShortVersionString": "1.0.0",
			"CFBundleVersion":            "1",
		}, plist.BinaryFormat)
		codeResBytes, _ := plist.MarshalIndent(map[string]any{
			"files": map[string]any{},
			"rules": map[string]any{"^.*": true},
		}, plist.XMLFormat, "  ")
		entXML, _ := plist.MarshalIndent(map[string]any{
			"application-identifier":              entAppID,
			"com.apple.developer.team-identifier": teamID,
		}, plist.XMLFormat, "  ")
		entBlob := make([]byte, 8+len(entXML))
		binary.BigEndian.PutUint32(entBlob[0:4], 0xfade7171)
		binary.BigEndian.PutUint32(entBlob[4:8], uint32(len(entBlob)))
		copy(entBlob[8:], entXML)

		const (
			codeLimit       = 4096
			fixedDataSize   = 8192
			lcSegment64Size = 72
			lcCodeSigSize   = 16
			sizeOfCmds      = lcSegment64Size*2 + lcCodeSigSize
		)
		machoCode := make([]byte, codeLimit)
		binary.LittleEndian.PutUint32(machoCode[0:4], 0xfeedfacf)
		binary.LittleEndian.PutUint32(machoCode[4:8], 0x0100000c)
		binary.LittleEndian.PutUint32(machoCode[12:16], 2)
		binary.LittleEndian.PutUint32(machoCode[16:20], 3)
		binary.LittleEndian.PutUint32(machoCode[20:24], sizeOfCmds)
		// __TEXT segment
		seg0 := machoCode[32 : 32+lcSegment64Size]
		binary.LittleEndian.PutUint32(seg0[0:4], 0x19)
		binary.LittleEndian.PutUint32(seg0[4:8], lcSegment64Size)
		copy(seg0[8:24], "__TEXT")
		binary.LittleEndian.PutUint64(seg0[24:32], 0x100000000)
		binary.LittleEndian.PutUint64(seg0[32:40], codeLimit)
		binary.LittleEndian.PutUint64(seg0[40:48], 0)
		binary.LittleEndian.PutUint64(seg0[48:56], codeLimit)
		// __LINKEDIT segment
		seg1 := machoCode[32+lcSegment64Size : 32+lcSegment64Size*2]
		binary.LittleEndian.PutUint32(seg1[0:4], 0x19)
		binary.LittleEndian.PutUint32(seg1[4:8], lcSegment64Size)
		copy(seg1[8:24], "__LINKEDIT")
		binary.LittleEndian.PutUint64(seg1[24:32], 0x100010000)
		binary.LittleEndian.PutUint64(seg1[32:40], fixedDataSize)
		binary.LittleEndian.PutUint64(seg1[40:48], codeLimit)
		binary.LittleEndian.PutUint64(seg1[48:56], fixedDataSize)
		// LC_CODE_SIGNATURE
		csCmd := machoCode[32+lcSegment64Size*2 : 32+sizeOfCmds]
		binary.LittleEndian.PutUint32(csCmd[0:4], 0x1d)
		binary.LittleEndian.PutUint32(csCmd[4:8], lcCodeSigSize)
		binary.LittleEndian.PutUint32(csCmd[8:12], codeLimit)
		binary.LittleEndian.PutUint32(csCmd[12:16], fixedDataSize)

		identBytes := append([]byte(bundleID), 0)
		teamBytes := append([]byte(teamID), 0)
		identOff := uint32(52)
		teamOff := identOff + uint32(len(identBytes))
		hashOff := teamOff + uint32(len(teamBytes)) + 5*32
		cdLen := hashOff + 32
		cd := make([]byte, cdLen)
		binary.BigEndian.PutUint32(cd[0:4], 0xfade0c02)
		binary.BigEndian.PutUint32(cd[4:8], cdLen)
		binary.BigEndian.PutUint32(cd[8:12], 0x20400)
		binary.BigEndian.PutUint32(cd[16:20], hashOff)
		binary.BigEndian.PutUint32(cd[20:24], identOff)
		binary.BigEndian.PutUint32(cd[24:28], 5)
		binary.BigEndian.PutUint32(cd[28:32], 1)
		binary.BigEndian.PutUint32(cd[32:36], codeLimit)
		cd[36] = 32
		cd[37] = 2
		cd[39] = 12
		binary.BigEndian.PutUint32(cd[48:52], teamOff)
		copy(cd[identOff:], identBytes)
		copy(cd[teamOff:], teamBytes)

		ih := sha256.Sum256(infoBytes)
		rh := sha256.Sum256(codeResBytes)
		eh := sha256.Sum256(entBlob)
		ch := sha256.Sum256(machoCode)
		copy(cd[hashOff-32:hashOff], ih[:])
		copy(cd[hashOff-96:hashOff-64], rh[:])
		copy(cd[hashOff-160:hashOff-128], eh[:])
		copy(cd[hashOff:hashOff+32], ch[:])

		cdTmp := filepath.Join(tmp, "h02-cd.bin")
		sigTmp := filepath.Join(tmp, "h02-sig.der")
		_ = os.WriteFile(cdTmp, cd, 0o600)
		if out, err := exec.Command("openssl", "cms", "-sign", "-binary", "-in", cdTmp, "-signer", certFile, "-inkey", keyFile, "-outform", "DER", "-out", sigTmp, "-nosmimecap").CombinedOutput(); err != nil {
			t.Fatalf("openssl cms -sign failed: %v (%s)", err, string(out))
		}
		cmsDER, err := os.ReadFile(sigTmp)
		if err != nil {
			t.Fatal(err)
		}
		sigBlob := make([]byte, 8+len(cmsDER))
		binary.BigEndian.PutUint32(sigBlob[0:4], 0xfade0b01)
		binary.BigEndian.PutUint32(sigBlob[4:8], uint32(len(sigBlob)))
		copy(sigBlob[8:], cmsDER)

		cdOff := uint32(12 + 3*8)
		entOff := cdOff + uint32(len(cd))
		sigOff := entOff + uint32(len(entBlob))
		sbLen := sigOff + uint32(len(sigBlob))
		sb := make([]byte, sbLen)
		binary.BigEndian.PutUint32(sb[0:4], 0xfade0cc0)
		binary.BigEndian.PutUint32(sb[4:8], sbLen)
		binary.BigEndian.PutUint32(sb[8:12], 3)
		binary.BigEndian.PutUint32(sb[12:16], 0)
		binary.BigEndian.PutUint32(sb[16:20], cdOff)
		binary.BigEndian.PutUint32(sb[20:24], 5)
		binary.BigEndian.PutUint32(sb[24:28], entOff)
		binary.BigEndian.PutUint32(sb[28:32], 0x10000)
		binary.BigEndian.PutUint32(sb[32:36], sigOff)
		copy(sb[cdOff:], cd)
		copy(sb[entOff:], entBlob)
		copy(sb[sigOff:], sigBlob)

		fullMachO := make([]byte, codeLimit+fixedDataSize)
		copy(fullMachO[:codeLimit], machoCode)
		copy(fullMachO[codeLimit:], sb)

		return makeZipBytes(t, map[string][]byte{
			"Payload/SecApp.app/Info.plist":                   infoBytes,
			"Payload/SecApp.app/SecApp":                       fullMachO,
			"Payload/SecApp.app/embedded.mobileprovision":     prov,
			"Payload/SecApp.app/_CodeSignature/CodeResources": codeResBytes,
		})
	}

	goodIPA := makeSignedAdHocIPA(t, "com.corp.demo")
	otherCorpIPA := makeSignedAdHocIPA(t, "com.corp.other")
	evilIPA := makeSignedAdHocIPA(t, "com.evil.rogue")

	// 1. Ordinary UploadToken MUST be rejected with 403 and NEVER invoke zsign.
	r1 := multipartUpload(t, srv, uploadTok, map[string]string{
		"app": "corpapp", "kind": "ios-adhoc", "resign": "true", "silent": "true",
	}, "good.ipa", goodIPA)
	if r1.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for ordinary upload token requesting resign, got %d (%s)", r1.Code, r1.Body.String())
	}
	admin := multipartUpload(t, srv, srv.cfg.AdminToken, map[string]string{
		"app": "corpapp", "kind": "ios-adhoc", "resign": "true", "silent": "true",
	}, "good.ipa", goodIPA)
	if admin.Code != http.StatusForbidden {
		t.Fatalf("dedicated token required, got %d for admin", admin.Code)
	}

	// 2. SignToken with non-matching bundle_id or app-bundle binding mismatch MUST be rejected with 403 and NEVER invoke zsign.
	for _, tc := range []struct {
		name string
		app  string
		ipa  []byte
	}{
		{"disallowed-bundle", "corpapp", evilIPA},
		{"app-bundle-binding-mismatch", "corpapp", otherCorpIPA},
		{"wrong-app-slug", "otherapp", goodIPA},
	} {
		rr := multipartUpload(t, srv, signTok, map[string]string{
			"app": tc.app, "kind": "ios-adhoc", "resign": "true", "silent": "true",
		}, "in.ipa", tc.ipa)
		if rr.Code != http.StatusForbidden {
			t.Fatalf("case %s: expected 403, got %d (%s)", tc.name, rr.Code, rr.Body.String())
		}
	}
	if _, err := os.Stat(zsignCalls); !os.IsNotExist(err) {
		t.Fatal("zsign was invoked despite unauthorized/disallowed requests!")
	}

	// 3. Post-resign defense: if zsign output does NOT embed the exact server provisioning profile, MUST reject (403)!
	rBadProf := multipartUpload(t, srv, signTok, map[string]string{
		"app": "corpapp", "kind": "ios-adhoc", "resign": "true", "silent": "true",
	}, "good.ipa", goodIPA)
	if rBadProf.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when resigned output lacks exact server provisioning profile, got %d (%s)", rBadProf.Code, rBadProf.Body.String())
	}

	// 4. Post-resign defense: if zsign output drifts CFBundleIdentifier, MUST reject (403)!
	_ = os.WriteFile(zsignOutputFile, makeStubIPAWithProfile("com.corp.other", serverProvBytes), 0o600)
	rDrift := multipartUpload(t, srv, signTok, map[string]string{
		"app": "corpapp", "kind": "ios-adhoc", "resign": "true", "silent": "true",
	}, "good.ipa", goodIPA)
	if rDrift.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when resigned output bundle_id drifted from target, got %d (%s)", rDrift.Code, rDrift.Body.String())
	}

	// 4b. B-01: Stub 3-file IPA (no Mach-O executable, empty <plist/> CodeResources) MUST be rejected (403)!
	_ = os.WriteFile(zsignOutputFile, makeStubIPAWithProfile("com.corp.demo", serverProvBytes), 0o600)
	rStub := multipartUpload(t, srv, signTok, map[string]string{
		"app": "corpapp", "kind": "ios-adhoc", "resign": "true", "silent": "true",
	}, "good.ipa", goodIPA)
	if rStub.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when resigned output is a stub without real Mach-O signature, got %d (%s)", rStub.Code, rStub.Body.String())
	}

	// 4c. B-01: Mach-O IPA signed by a ROGUE certificate MUST be rejected (403)!
	_ = os.WriteFile(zsignOutputFile, makeSignedMachOIPA("com.corp.demo", "TEAM123456", "TEAM123456.com.corp.demo", rogueKeyPath, rogueCertPath, serverProvBytes), 0o600)
	rRogue := multipartUpload(t, srv, signTok, map[string]string{
		"app": "corpapp", "kind": "ios-adhoc", "resign": "true", "silent": "true",
	}, "good.ipa", goodIPA)
	if rRogue.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when resigned Mach-O is signed by rogue certificate, got %d (%s)", rRogue.Code, rRogue.Body.String())
	}

	// 4d. B-01: Mach-O IPA with mismatched signed entitlement application-identifier (Apple QA1879) MUST be rejected (403)!
	_ = os.WriteFile(zsignOutputFile, makeSignedMachOIPA("com.corp.demo", "TEAM123456", "WRONGPFX99.com.corp.demo", srvKeyPath, srvCertPath, serverProvBytes), 0o600)
	rWrongEnt := multipartUpload(t, srv, signTok, map[string]string{
		"app": "corpapp", "kind": "ios-adhoc", "resign": "true", "silent": "true",
	}, "good.ipa", goodIPA)
	if rWrongEnt.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when resigned Mach-O entitlements mismatch profile prefix, got %d (%s)", rWrongEnt.Code, rWrongEnt.Body.String())
	}

	// 5. Authorized resign whose output has genuine server-signed Mach-O CodeDirectory + QA1879 Entitlements + CMS signature succeeds (201)
	// and ignores spoofed caller bundle_id form field.
	_ = os.WriteFile(zsignOutputFile, makeSignedMachOIPA("com.corp.demo", "TEAM123456", "TEAM123456.com.corp.demo", srvKeyPath, srvCertPath, serverProvBytes), 0o600)
	rOK := multipartUpload(t, srv, signTok, map[string]string{
		"app": "corpapp", "kind": "ios-adhoc", "bundle_id": "com.spoofed.caller", "resign": "true", "silent": "true",
	}, "good.ipa", goodIPA)
	if rOK.Code != http.StatusCreated {
		t.Fatalf("expected authorized cryptographically signed resign 201, got %d (%s)", rOK.Code, rOK.Body.String())
	}
	var resOK model.ReleaseResponse
	_ = json.Unmarshal(rOK.Body.Bytes(), &resOK)
	if resOK.BundleID != "com.corp.demo" || !resOK.Meta.SignVerified {
		t.Fatalf("expected parsed BundleID com.corp.demo and SignVerified=true, got bundle=%q meta=%+v", resOK.BundleID, resOK.Meta)
	}
}

func TestSecurity_H05_And_M06_ConfigValidation(t *testing.T) {
	baseCfg := func() Config {
		return Config{
			ListenAddr: "127.0.0.1:0",
			BaseURL:    "https://drop.example.com",
			DataDir:    t.TempDir(),
			AdminToken: "real-random-admin-token-0123456789",
		}
	}

	// H-05: Placeholder, short, low-diversity, whitespace, and cross-role duplicate tokens must fail.
	badTokens := []string{
		"",
		"short-123",
		"REPLACE_WITH_ADMIN_TOKEN",
		"replace_with_something_very_long_12345",
		"changeme-please-0123456789",
		"aaaaaaaaaaaaaaaaaaaa",
		"has spaces in token 0123456789",
	}
	for _, bad := range badTokens {
		cfg := baseCfg()
		cfg.AdminToken = bad
		err := cfg.Validate()
		if err == nil {
			t.Fatalf("expected invalid AdminToken %q to fail validation", bad)
		}
		if bad != "" && strings.Contains(err.Error(), bad) {
			t.Fatalf("validation error leaked secret token %q: %v", bad, err)
		}
	}

	// Upload token cannot reuse AdminToken or be weak.
	cfgDup := baseCfg()
	cfgDup.UploadTokens = []string{cfgDup.AdminToken}
	if err := cfgDup.Validate(); err == nil {
		t.Fatal("expected duplicate upload/admin token to fail validation")
	}
	cfgShortUp := baseCfg()
	cfgShortUp.UploadTokens = []string{"alpha:short"}
	if err := cfgShortUp.Validate(); err == nil {
		t.Fatal("expected short scoped upload token to fail validation")
	}

	// M-06: Non-loopback HTTP URLs must be rejected for BaseURL, OIDC.Issuer, WebhookURL, BarkURL.
	cfgHTTPBase := baseCfg()
	cfgHTTPBase.BaseURL = "http://drop.example.com"
	if err := cfgHTTPBase.Validate(); err == nil {
		t.Fatal("expected remote http:// BaseURL to be rejected")
	}

	cfgHTTPWebhook := baseCfg()
	cfgHTTPWebhook.WebhookURL = "http://hooks.example.com/secret"
	if err := cfgHTTPWebhook.Validate(); err == nil {
		t.Fatal("expected remote http:// WebhookURL to be rejected")
	}

	cfgHTTPBark := baseCfg()
	cfgHTTPBark.BarkURL = "http://bark.example.com/key"
	if err := cfgHTTPBark.Validate(); err == nil {
		t.Fatal("expected remote http:// BarkURL to be rejected")
	}

	cfgLoopback := baseCfg()
	cfgLoopback.BaseURL = "http://127.0.0.1:8090"
	cfgLoopback.WebhookURL = "http://127.0.0.1:9999/hook"
	if err := cfgLoopback.Validate(); err != nil {
		t.Fatalf("expected loopback http:// to be allowed: %v", err)
	}
}

func TestSecurity_M01_ProjectScopedTokensAndOwnerIsolation(t *testing.T) {
	const (
		tokAlpha = "alpha-upload-token-0123456789"
		tokBeta  = "beta-upload-token-01234567890"
		tokUnsc1 = "unscoped-one-token-0123456789"
		tokUnsc2 = "unscoped-two-token-0123456789"
		adminTok = "admin-secret-token-0123456789"
	)

	srv, _ := newTestServer(t, func(c *Config) {
		c.AdminToken = adminTok
		c.UploadTokens = []string{
			"alpha:" + tokAlpha,
			"beta:" + tokBeta,
			tokUnsc1,
			tokUnsc2,
		}
		c.MaxReleasesPerApp = 1
	})

	zipData := makeZipBytes(t, map[string][]byte{"index.html": []byte("<h1>ok</h1>")})

	// 1. Alpha token cannot upload to beta app.
	rWrongApp := multipartUpload(t, srv, tokAlpha, map[string]string{
		"app": "beta", "kind": "web", "silent": "true",
	}, "site.zip", zipData)
	if rWrongApp.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for alpha token uploading to beta, got %d", rWrongApp.Code)
	}

	// 2. Alpha uploads to alpha; beta uploads to beta.
	rAlpha := multipartUpload(t, srv, tokAlpha, map[string]string{
		"app": "alpha", "kind": "web", "silent": "true",
	}, "site.zip", zipData)
	if rAlpha.Code != http.StatusCreated {
		t.Fatalf("alpha upload failed: %d", rAlpha.Code)
	}
	var relAlpha model.ReleaseResponse
	_ = json.Unmarshal(rAlpha.Body.Bytes(), &relAlpha)

	// 3. Upload tokens MUST NOT read release or group details via GET API (admin-only).
	getReq := httptest.NewRequest(http.MethodGet, "/api/v1/releases/"+relAlpha.Token, nil)
	getReq.Header.Set("Authorization", "Bearer "+tokAlpha)
	getRec := httptest.NewRecorder()
	srv.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for upload token on GET /api/v1/releases/{token}, got %d", getRec.Code)
	}

	// 4. Another token CANNOT group relAlpha.Token (owner mismatch).
	grpBody, _ := json.Marshal(map[string]any{
		"app": "alpha", "tokens": []string{relAlpha.Token}, "silent": true,
	})
	gReq := httptest.NewRequest(http.MethodPost, "/api/v1/groups", bytes.NewReader(grpBody))
	gReq.Header.Set("Content-Type", "application/json")
	gReq.Header.Set("Authorization", "Bearer "+tokUnsc1)
	gRec := httptest.NewRecorder()
	srv.ServeHTTP(gRec, gReq)
	if gRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when grouping another token's release, got %d (%s)", gRec.Code, gRec.Body.String())
	}

	// 5. Retention isolation: MaxReleasesPerApp=1 for unscoped tokUnsc2 uploading to "shared"
	// MUST NOT evict tokUnsc1's release in "shared".
	r1 := multipartUpload(t, srv, tokUnsc1, map[string]string{
		"app": "shared", "kind": "web", "silent": "true",
	}, "site.zip", zipData)
	if r1.Code != http.StatusCreated {
		t.Fatalf("unscoped1 upload failed: %d", r1.Code)
	}
	var rel1 model.ReleaseResponse
	_ = json.Unmarshal(r1.Body.Bytes(), &rel1)

	r2 := multipartUpload(t, srv, tokUnsc2, map[string]string{
		"app": "shared", "kind": "web", "silent": "true",
	}, "site.zip", zipData)
	if r2.Code != http.StatusCreated {
		t.Fatalf("unscoped2 upload failed: %d", r2.Code)
	}

	// rel1 must still be active (200 on landing page).
	landRec := httptest.NewRecorder()
	srv.ServeHTTP(landRec, httptest.NewRequest(http.MethodGet, "/r/"+rel1.Token, nil))
	if landRec.Code != http.StatusOK {
		t.Fatalf("expected tokUnsc1 release to survive tokUnsc2 upload (owner-scoped retention), got %d", landRec.Code)
	}

	// 6. Admin group GET works; upload token GET /api/v1/groups/{token} is rejected with 401.
	ownGrpBody, _ := json.Marshal(map[string]any{
		"app": "alpha", "tokens": []string{relAlpha.Token}, "silent": true,
	})
	ownGReq := httptest.NewRequest(http.MethodPost, "/api/v1/groups", bytes.NewReader(ownGrpBody))
	ownGReq.Header.Set("Content-Type", "application/json")
	ownGReq.Header.Set("Authorization", "Bearer "+tokAlpha)
	ownGRec := httptest.NewRecorder()
	srv.ServeHTTP(ownGRec, ownGReq)
	if ownGRec.Code != http.StatusCreated {
		t.Fatalf("expected alpha token to group its own release, got %d (%s)", ownGRec.Code, ownGRec.Body.String())
	}
	var grp model.ReleaseGroupResponse
	_ = json.Unmarshal(ownGRec.Body.Bytes(), &grp)

	getGrpReq := httptest.NewRequest(http.MethodGet, "/api/v1/groups/"+grp.Token, nil)
	getGrpReq.Header.Set("Authorization", "Bearer "+tokAlpha)
	getGrpRec := httptest.NewRecorder()
	srv.ServeHTTP(getGrpRec, getGrpReq)
	if getGrpRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for upload token on GET /api/v1/groups/{token}, got %d", getGrpRec.Code)
	}
}

func TestSecurity_M02_And_L02_Concurrent2FAAndEncryptedTOTPSecret(t *testing.T) {
	srv, now := newTestServer(t, func(c *Config) {
		c.AdminUsername = "boss"
		c.AdminPassword = "StrongAdminPassword!2026"
		c.DataEncryptionKey = "test-enc-key-" + strings.Repeat("ab", 10)
	})

	// L-02: Database file permissions must be 0600.
	dbPath := filepath.Join(srv.cfg.DataDir, "droplane.db")
	if fi, err := os.Stat(dbPath); err != nil || fi.Mode().Perm()&0o077 != 0 {
		t.Fatalf("expected 0600 db permissions, err=%v mode=%04o", err, fi.Mode().Perm())
	}

	// Log in with password, enable TOTP 2FA, and verify encrypted secret at rest.
	loginForm := url.Values{"username": {"boss"}, "password": {"StrongAdminPassword!2026"}}
	loginReq := httptest.NewRequest(http.MethodPost, "/admin/login", strings.NewReader(loginForm.Encode()))
	loginReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	loginRec := httptest.NewRecorder()
	srv.ServeHTTP(loginRec, loginReq)
	var sessCookie *http.Cookie
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == cookieAdminSession {
			sessCookie = c
		}
	}
	if sessCookie == nil {
		t.Fatal("missing session cookie")
	}

	secReq := httptest.NewRequest(http.MethodGet, "/admin/security", nil)
	secReq.AddCookie(sessCookie)
	secRec := httptest.NewRecorder()
	srv.ServeHTTP(secRec, secReq)
	csrf := extractCSRFToken(t, secRec.Body.String())

	// Begin 2FA setup.
	begReq := httptest.NewRequest(http.MethodPost, "/admin/security/2fa/begin", strings.NewReader(url.Values{"_csrf": {csrf}}.Encode()))
	begReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	begReq.AddCookie(sessCookie)
	begRec := httptest.NewRecorder()
	srv.ServeHTTP(begRec, begReq)
	var setupCookie *http.Cookie
	for _, c := range begRec.Result().Cookies() {
		if c.Name == cookie2FASetup {
			setupCookie = c
		}
	}
	if setupCookie == nil {
		t.Fatal("missing 2FA setup cookie")
	}

	// Read secret from /admin/security page (<div class="secret-box">ABCD EFGH ...</div>).
	secReq2 := httptest.NewRequest(http.MethodGet, "/admin/security", nil)
	secReq2.AddCookie(sessCookie)
	secReq2.AddCookie(setupCookie)
	secRec2 := httptest.NewRecorder()
	srv.ServeHTTP(secRec2, secReq2)
	reSecret := regexp.MustCompile(`<div class="secret-box">([^<]+)</div>`)
	sm := reSecret.FindStringSubmatch(secRec2.Body.String())
	if len(sm) < 2 {
		t.Fatalf("could not extract pending TOTP secret from security page")
	}
	totpSecret := strings.ReplaceAll(strings.TrimSpace(sm[1]), " ", "")

	// Enable 2FA via /admin/security/2fa/confirm.
	code, _, _ := auth.GenerateTOTPCode(totpSecret, *now)
	enReq := httptest.NewRequest(http.MethodPost, "/admin/security/2fa/confirm", strings.NewReader(url.Values{
		"_csrf": {csrf}, "code": {code},
	}.Encode()))
	enReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	enReq.AddCookie(sessCookie)
	enReq.AddCookie(setupCookie)
	enRec := httptest.NewRecorder()
	srv.ServeHTTP(enRec, enReq)
	if enRec.Code != http.StatusSeeOther {
		t.Fatalf("enable 2FA failed: %d", enRec.Code)
	}

	// L-02: Stored TOTP secret in SQLite MUST be encrypted (enc:v1:) and not contain plaintext.
	acc, err := srv.store.GetAdminAccount(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !auth.IsSealedSecret(acc.TOTPSecret) || strings.Contains(acc.TOTPSecret, totpSecret) {
		t.Fatalf("expected encrypted TOTP secret in SQLite, got %q", acc.TOTPSecret)
	}

	// Advance time to next TOTP window so code is fresh, then trigger password login -> 2FA challenge.
	*now = now.Add(60 * time.Second)
	loginReq2 := httptest.NewRequest(http.MethodPost, "/admin/login", strings.NewReader(loginForm.Encode()))
	loginReq2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	loginRec2 := httptest.NewRecorder()
	srv.ServeHTTP(loginRec2, loginReq2)
	var chCookie *http.Cookie
	for _, c := range loginRec2.Result().Cookies() {
		if c.Name == cookie2FAChallenge {
			chCookie = c
		}
	}
	if chCookie == nil {
		t.Fatal("missing 2FA challenge cookie")
	}

	// M-02: Fire 10 concurrent TOTP verifications with the SAME challenge and code -> EXACTLY 1 must succeed!
	freshCode, _, _ := auth.GenerateTOTPCode(totpSecret, *now)
	var (
		wg        sync.WaitGroup
		successes atomic.Int32
	)
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodPost, "/admin/login/2fa", strings.NewReader(url.Values{"code": {freshCode}}.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.AddCookie(chCookie)
			rr := httptest.NewRecorder()
			srv.ServeHTTP(rr, req)
			if rr.Code == http.StatusSeeOther && rr.Header().Get("Location") == "/admin" {
				successes.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := successes.Load(); got != 1 {
		t.Fatalf("expected exactly 1 concurrent 2FA success, got %d", got)
	}
}

func TestSecurity_M03_AdminOIDCOnlyEnforcedServerSide(t *testing.T) {
	// Pre-seed a database with an existing local admin account + active password session.
	dataDir := t.TempDir()
	st, err := store.Open(filepath.Join(dataDir, "droplane.db"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	hash, _ := auth.HashPassword("LegacyLocalPassword!2026")
	if err := st.UpsertAdminAccount(context.Background(), "legacyadmin", hash, now); err != nil {
		t.Fatal(err)
	}
	rawTok, _ := auth.RandomTokenBase64URL(32)
	rawHash := auth.HashOpaqueToken(rawTok)
	if err := st.CreateAdminSession(context.Background(), &store.AdminSession{
		TokenHash:         rawHash,
		CSRFToken:         "csrf-legacy",
		Subject:           "legacyadmin",
		DisplayName:       "legacyadmin",
		AuthMethod:        "password",
		CredentialVersion: 1,
		CreatedAt:         now,
		LastSeenAt:        now,
		ExpiresAt:         now.Add(24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	// Start server in strict OIDC-only mode.
	srv, _ := newTestServer(t, func(c *Config) {
		c.DataDir = dataDir
		c.AdminOIDCOnly = true
		c.OIDC = auth.OIDCConfig{
			Issuer:        "https://idp.example.com/app",
			ClientID:      "droplane",
			AllowedGroups: []string{"admins"},
		}
	})

	// 1. Existing legacy password session MUST have been invalidated on startup.
	dashReq := httptest.NewRequest(http.MethodGet, "/admin", nil)
	dashReq.AddCookie(&http.Cookie{Name: cookieAdminSession, Value: rawTok})
	dashRec := httptest.NewRecorder()
	srv.ServeHTTP(dashRec, dashReq)
	if dashRec.Code == http.StatusOK && strings.Contains(dashRec.Body.String(), "legacyadmin") {
		t.Fatal("expected legacy password session to be rejected in AdminOIDCOnly mode")
	}

	// 2. Direct POST /admin/login with legacy password OR admin token MUST be rejected without issuing a session cookie.
	for _, form := range []url.Values{
		{"username": {"legacyadmin"}, "password": {"LegacyLocalPassword!2026"}},
		{"token": {"admin-secret-token-0123456789"}},
	} {
		req := httptest.NewRequest(http.MethodPost, "/admin/login", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()
		srv.ServeHTTP(rr, req)
		if rr.Code != http.StatusSeeOther || !strings.Contains(rr.Header().Get("Location"), "err=") {
			t.Fatalf("expected redirect with error for local/token login in AdminOIDCOnly mode, got %d loc=%q", rr.Code, rr.Header().Get("Location"))
		}
		for _, c := range rr.Result().Cookies() {
			if c.Name == cookieAdminSession && c.Value != "" {
				t.Fatal("AdminOIDCOnly mode must never issue session cookie for local/token login")
			}
		}
	}

	// 3. OIDC session with STALE PolicyHash MUST be rejected (H-04 policy binding).
	staleTok, _ := auth.RandomTokenBase64URL(32)
	staleHash := auth.HashOpaqueToken(staleTok)
	if err := srv.store.CreateAdminSession(context.Background(), &store.AdminSession{
		TokenHash:   staleHash,
		CSRFToken:   "csrf-stale",
		Subject:     "oidc-stale",
		DisplayName: "Stale OIDC",
		AuthMethod:  "oidc",
		PolicyHash:  "old-policy-fingerprint",
		CreatedAt:   now,
		LastSeenAt:  now,
		ExpiresAt:   now.Add(24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	staleReq := httptest.NewRequest(http.MethodGet, "/admin/security", nil)
	staleReq.AddCookie(&http.Cookie{Name: cookieAdminSession, Value: staleTok})
	staleRec := httptest.NewRecorder()
	srv.ServeHTTP(staleRec, staleReq)
	if staleRec.Code != http.StatusSeeOther {
		t.Fatalf("expected stale-policy OIDC session to be rejected, got %d", staleRec.Code)
	}

	// 4. Valid OIDC session in AdminOIDCOnly mode CANNOT create/update local admin account online.
	oidcTok, _ := auth.RandomTokenBase64URL(32)
	oidcHash := auth.HashOpaqueToken(oidcTok)
	if err := srv.store.CreateAdminSession(context.Background(), &store.AdminSession{
		TokenHash:   oidcHash,
		CSRFToken:   "csrf-oidc",
		Subject:     "oidc-user-1",
		DisplayName: "OIDC Admin",
		AuthMethod:  "oidc",
		PolicyHash:  srv.oidcPolicyHash(),
		CreatedAt:   now,
		LastSeenAt:  now,
		ExpiresAt:   now.Add(24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	accReq := httptest.NewRequest(http.MethodPost, "/admin/security/account", strings.NewReader(url.Values{
		"_csrf":            {"csrf-oidc"},
		"username":         {"backdoor"},
		"new_password":     {"BackdoorPassword!2026"},
		"confirm_password": {"BackdoorPassword!2026"},
	}.Encode()))
	accReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	accReq.AddCookie(&http.Cookie{Name: cookieAdminSession, Value: oidcTok})
	accRec := httptest.NewRecorder()
	srv.ServeHTTP(accRec, accReq)
	if accRec.Code != http.StatusSeeOther || !strings.Contains(accRec.Header().Get("Location"), "err=") {
		t.Fatalf("expected error redirect when creating local admin account in AdminOIDCOnly mode, got %d loc=%q", accRec.Code, accRec.Header().Get("Location"))
	}
	accAfter, _ := srv.store.GetAdminAccount(context.Background())
	if accAfter != nil && accAfter.Username == "backdoor" {
		t.Fatal("local admin account was modified despite AdminOIDCOnly mode!")
	}
}

func TestSecurity_M04_PasswordChangeInvalidatesOtherSessionsAtomically(t *testing.T) {
	srv, _ := newTestServer(t, func(c *Config) {
		c.AdminUsername = "admin"
		c.AdminPassword = "OldPassword!2026"
	})

	doLogin := func() *http.Cookie {
		req := httptest.NewRequest(http.MethodPost, "/admin/login", strings.NewReader(url.Values{
			"username": {"admin"}, "password": {"OldPassword!2026"},
		}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()
		srv.ServeHTTP(rr, req)
		for _, c := range rr.Result().Cookies() {
			if c.Name == cookieAdminSession {
				return c
			}
		}
		t.Fatalf("login failed: %d", rr.Code)
		return nil
	}

	sessA := doLogin()
	sessB := doLogin()

	// Get CSRF from sessA.
	secReq := httptest.NewRequest(http.MethodGet, "/admin/security", nil)
	secReq.AddCookie(sessA)
	secRec := httptest.NewRecorder()
	srv.ServeHTTP(secRec, secReq)
	csrfA := extractCSRFToken(t, secRec.Body.String())

	// Rotate password via sessA.
	updReq := httptest.NewRequest(http.MethodPost, "/admin/security/account", strings.NewReader(url.Values{
		"_csrf":            {csrfA},
		"username":         {"admin"},
		"current_password": {"OldPassword!2026"},
		"new_password":     {"NewPassword!2026"},
		"confirm_password": {"NewPassword!2026"},
	}.Encode()))
	updReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	updReq.AddCookie(sessA)
	updRec := httptest.NewRecorder()
	srv.ServeHTTP(updRec, updReq)
	if updRec.Code != http.StatusSeeOther || strings.Contains(updRec.Header().Get("Location"), "err=") {
		t.Fatalf("password update failed: %d loc=%s", updRec.Code, updRec.Header().Get("Location"))
	}

	// sessB MUST be immediately invalidated.
	checkB := httptest.NewRequest(http.MethodGet, "/admin/security", nil)
	checkB.AddCookie(sessB)
	recB := httptest.NewRecorder()
	srv.ServeHTTP(recB, checkB)
	if recB.Code != http.StatusSeeOther {
		t.Fatalf("expected sessB to be invalidated after password change, got %d", recB.Code)
	}
}

func TestSecurity_M05_TrustedProxyParsingAnd2FARateLimitAcrossRotatingIPs(t *testing.T) {
	trustTrue := true
	srv, now := newTestServer(t, func(c *Config) {
		c.TrustProxyHeaders = &trustTrue
		c.TrustedProxyCIDRs = []string{"127.0.0.1/32"}
		c.AdminUsername = "admin"
		c.AdminPassword = "StrongAdminPassword!2026"
	})

	// 1. Untrusted direct peer spoofing X-Forwarded-For MUST be ignored.
	rDirect := httptest.NewRequest(http.MethodGet, "/admin", nil)
	rDirect.RemoteAddr = "203.0.113.55:44444"
	rDirect.Header.Set("X-Forwarded-For", "1.1.1.1")
	if got := srv.clientIP(rDirect); got != "203.0.113.55" {
		t.Fatalf("expected untrusted peer IP 203.0.113.55, got %q", got)
	}

	// 2. Trusted proxy peer parses X-Forwarded-For right-to-left (ignoring attacker-injected leftmost entry).
	rProxied := httptest.NewRequest(http.MethodGet, "/admin", nil)
	rProxied.RemoteAddr = "127.0.0.1:55555"
	rProxied.Header.Set("X-Forwarded-For", "9.9.9.9, 198.51.100.77, 127.0.0.1")
	if got := srv.clientIP(rProxied); got != "198.51.100.77" {
		t.Fatalf("expected right-to-left non-proxy IP 198.51.100.77, got %q", got)
	}

	// 3. Rotating IPs on /admin/login/2fa MUST hit challenge/account rate limit and invalidate the challenge.
	secret, _ := auth.GenerateTOTPSecret()
	sealed, _ := srv.sealTOTPSecret(secret)
	if err := srv.store.EnableAdminTOTP(context.Background(), sealed, 0, []string{"unused"}, *now); err != nil {
		t.Fatal(err)
	}
	loginReq := httptest.NewRequest(http.MethodPost, "/admin/login", strings.NewReader(url.Values{
		"username": {"admin"}, "password": {"StrongAdminPassword!2026"},
	}.Encode()))
	loginReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	loginRec := httptest.NewRecorder()
	srv.ServeHTTP(loginRec, loginReq)
	var chCookie *http.Cookie
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == cookie2FAChallenge {
			chCookie = c
		}
	}
	if chCookie == nil {
		t.Fatal("expected 2FA challenge cookie")
	}

	// Attempt 5 wrong codes from 5 different direct IPs -> must hit per-challenge lockout,
	// redirect back to /admin?local=1&err=..., clear the 2FA cookie, and invalidate the challenge in DB.
	lockedOut := false
	for i := 0; i < 6; i++ {
		req := httptest.NewRequest(http.MethodPost, "/admin/login/2fa", strings.NewReader(url.Values{"code": {"000000"}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.RemoteAddr = fmt.Sprintf("198.51.100.%d:1234", i+1)
		req.AddCookie(chCookie)
		rr := httptest.NewRecorder()
		srv.ServeHTTP(rr, req)
		loc := rr.Header().Get("Location")
		if rr.Code == http.StatusSeeOther && strings.HasPrefix(loc, "/admin?local=1&err=") {
			lockedOut = true
			break
		}
	}
	if !lockedOut {
		t.Fatal("expected per-challenge 2FA lockout even when rotating source IPs")
	}

	// Even with the REAL valid TOTP code on a 7th IP, the invalidated challenge must NOT succeed.
	validCode, _, _ := auth.GenerateTOTPCode(secret, *now)
	reqFinal := httptest.NewRequest(http.MethodPost, "/admin/login/2fa", strings.NewReader(url.Values{"code": {validCode}}.Encode()))
	reqFinal.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqFinal.RemoteAddr = "198.51.100.99:1234"
	reqFinal.AddCookie(chCookie)
	rrFinal := httptest.NewRecorder()
	srv.ServeHTTP(rrFinal, reqFinal)
	if rrFinal.Code == http.StatusSeeOther && rrFinal.Header().Get("Location") == "/admin" {
		t.Fatal("expected invalidated 2FA challenge to stay rejected")
	}
}

func TestSecurity_M07_UploadMultipartResourceCaps(t *testing.T) {
	srv, _ := newTestServer(t, func(c *Config) {
		c.MaxUploadBytes = 1 << 20
	})

	// 1. Oversized form field (> 64 KiB) must return 400.
	rec1 := multipartUpload(t, srv, "admin-secret-token-0123456789", map[string]string{
		"app":   "demo",
		"kind":  "web",
		"notes": strings.Repeat("A", 70*1024),
	}, "site.zip", makeZipBytes(t, map[string][]byte{"index.html": []byte("<h1>x</h1>")}))
	if rec1.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for oversized form field, got %d (%s)", rec1.Code, rec1.Body.String())
	}

	// 2. Too many multipart parts (> 64) must return 400.
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	for i := 0; i < 70; i++ {
		_ = mw.WriteField(fmt.Sprintf("f%d", i), "v")
	}
	_ = mw.Close()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/releases", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Authorization", "Bearer admin-secret-token-0123456789")
	rec2 := httptest.NewRecorder()
	srv.ServeHTTP(rec2, req)
	if rec2.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for >64 multipart parts, got %d", rec2.Code)
	}
}

func TestSecurity_M08_ConcurrentQuotaReservationCannotOversubscribe(t *testing.T) {
	// Set tight storage quota allowing at most ONE 20 KiB web archive, then upload 6 concurrently.
	payload := bytes.Repeat([]byte("ABCDEFGH12345678"), 1200) // ~19.2 KiB uncompressed
	zipData := makeZipBytes(t, map[string][]byte{
		"index.html": []byte("<h1>quota</h1>"),
		"data.txt":   payload,
	})

	srv, _ := newTestServer(t, func(c *Config) {
		c.MaxStorageBytes = int64(len(payload)) + 4096 // fits 1 release, NOT 2
		c.MaxConcurrentUploads = 8
	})

	var (
		wg        sync.WaitGroup
		succeeded atomic.Int32
		rejected  atomic.Int32
	)
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			rr := multipartUpload(t, srv, "admin-secret-token-0123456789", map[string]string{
				"app": fmt.Sprintf("q%d", idx), "kind": "web", "silent": "true",
			}, "site.zip", zipData)
			switch rr.Code {
			case http.StatusCreated:
				succeeded.Add(1)
			case http.StatusInsufficientStorage:
				rejected.Add(1)
			default:
				t.Errorf("unexpected status %d: %s", rr.Code, rr.Body.String())
			}
		}(i)
	}
	wg.Wait()
	if succeeded.Load() != 1 || rejected.Load() != 5 {
		t.Fatalf("expected exactly 1 upload within quota and 5 rejected (507), got ok=%d rejected=%d", succeeded.Load(), rejected.Load())
	}
	// Reserved bytes must return to 0 after all requests finish.
	srv.quotaMu.Lock()
	rem := srv.reservedBytes
	srv.quotaMu.Unlock()
	if rem != 0 {
		t.Fatalf("quota reservation leaked: reservedBytes=%d", rem)
	}
}

func TestSecurity_M09_InFlightUploadProtectedFromConcurrentGC(t *testing.T) {
	srv, _ := newTestServer(t, nil)
	zipData := makeZipBytes(t, map[string][]byte{"index.html": []byte("<h1>inflight-safe</h1>")})

	var (
		gcRan atomic.Bool
		gcErr error
	)
	srv.beforeCommitHook = func() {
		// Run GC right after artifact dir is moved into artifacts/<token> and BEFORE DB Create commits!
		_, _, gcErr = srv.RunGC(context.Background())
		gcRan.Store(true)
	}

	rec := multipartUpload(t, srv, "admin-secret-token-0123456789", map[string]string{
		"app": "raceapp", "kind": "web", "silent": "true",
	}, "site.zip", zipData)
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload failed under concurrent GC: %d %s", rec.Code, rec.Body.String())
	}
	if !gcRan.Load() || gcErr != nil {
		t.Fatalf("expected beforeCommitHook GC to succeed cleanly, ran=%v err=%v", gcRan.Load(), gcErr)
	}
	var rel model.ReleaseResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &rel)

	// M-09: A second server instance pointing to the SAME DataDir MUST be rejected by single-instance lock.
	if _, err := New(Config{
		ListenAddr: "127.0.0.1:0",
		BaseURL:    "https://drop.example.com",
		DataDir:    srv.cfg.DataDir,
		AdminToken: "admin-secret-token-0123456789",
	}); err == nil {
		t.Fatal("expected second server instance on locked DataDir to be rejected")
	}

	// Artifact must still be completely intact and servable!
	req := httptest.NewRequest(http.MethodGet, "https://"+rel.Token+".p.example.com/", nil)
	req.Host = rel.Token + ".p.example.com"
	rr := httptest.NewRecorder()
	srv.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "inflight-safe") {
		t.Fatalf("in-flight artifact was corrupted/deleted by GC! code=%d body=%q", rr.Code, rr.Body.String())
	}
}

func TestSecurity_M10_RevokeTruthfullyReportsFileDeletionFailures(t *testing.T) {
	srv, _ := newTestServer(t, nil)
	zipData := makeZipBytes(t, map[string][]byte{"index.html": []byte("<h1>revoke-me</h1>")})
	rec := multipartUpload(t, srv, "admin-secret-token-0123456789", map[string]string{
		"app": "revapp", "kind": "web", "silent": "true",
	}, "site.zip", zipData)
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload failed: %d", rec.Code)
	}
	var rel model.ReleaseResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &rel)

	// Simulate disk removal failure during DELETE /api/v1/releases/{token}.
	srv.removeDirFn = func(string) error { return errors.New("simulated EBUSY") }

	delReq := httptest.NewRequest(http.MethodDelete, "/api/v1/releases/"+rel.Token, nil)
	delReq.Header.Set("Authorization", "Bearer admin-secret-token-0123456789")
	delRec := httptest.NewRecorder()
	srv.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusOK {
		t.Fatalf("expected 200 with truthful partial outcome, got %d %s", delRec.Code, delRec.Body.String())
	}
	var outcome struct {
		Token          string `json:"token"`
		Status         string `json:"status"`
		AccessRevoked  bool   `json:"access_revoked"`
		FilesDeleted   bool   `json:"files_deleted"`
		ReclaimedBytes int64  `json:"reclaimed_bytes"`
		CleanupError   string `json:"cleanup_error"`
	}
	if err := json.Unmarshal(delRec.Body.Bytes(), &outcome); err != nil {
		t.Fatal(err)
	}
	if outcome.Status != "revoked_pending_cleanup" || !outcome.AccessRevoked || outcome.FilesDeleted || outcome.ReclaimedBytes != 0 || outcome.CleanupError == "" {
		t.Fatalf("expected truthful partial failure outcome, got %+v", outcome)
	}

	// Public link MUST already be 410 Gone (access revoked).
	pubRec := httptest.NewRecorder()
	srv.ServeHTTP(pubRec, httptest.NewRequest(http.MethodGet, "/r/"+rel.Token, nil))
	if pubRec.Code != http.StatusGone {
		t.Fatalf("expected 410 Gone after revoke, got %d", pubRec.Code)
	}

	// Restore disk removal and run GC -> directory is reclaimed and DB file_size cleared.
	srv.removeDirFn = os.RemoveAll
	if _, _, err := srv.RunGC(context.Background()); err != nil {
		t.Fatalf("RunGC failed: %v", err)
	}
	if _, err := os.Stat(srv.artifactDir(rel.Token)); !os.IsNotExist(err) {
		t.Fatal("expected GC to clean up previously failed artifact dir")
	}
}

func TestSecurity_M11_APKVerificationAndHonestStatus(t *testing.T) {
	tmp := t.TempDir()
	const trustedDigest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	// Mock apksigner script reads control state from files in tmp (since VerifyAPKWithApksigner scrubs cmd.Env).
	modeFile := filepath.Join(tmp, "mode.txt")
	digestFile := filepath.Join(tmp, "digest.txt")
	mockSigner := filepath.Join(tmp, "mock-apksigner.sh")
	script := `#!/bin/sh
MODE=$(cat "` + modeFile + `" 2>/dev/null || echo "ok")
DIGEST=$(cat "` + digestFile + `" 2>/dev/null || echo "")
if [ "$MODE" = "fail" ]; then
  echo "DOES NOT VERIFY" >&2
  exit 1
fi
echo "Verified using v1 scheme (JAR signing): false"
echo "Verified using v2 scheme (APK Signature Scheme v2): true"
echo "Verified using v3 scheme (APK Signature Scheme v3): true"
echo "Number of signers: 1"
echo "Signer #1 certificate SHA-256 digest: ${DIGEST}"
echo "Signer #1 public key SHA-256 digest: ` + strings.Repeat("ab", 32) + `"
`
	if err := os.WriteFile(mockSigner, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	srv, _ := newTestServer(t, func(c *Config) {
		c.APKSignerBin = mockSigner
		c.APKAllowedSignerSHA256 = []string{trustedDigest}
		c.APKRequireVerified = true
	})

	// 1. Placeholder corrupt APK rejected (400).
	badAPK := makeZipBytes(t, map[string][]byte{"AndroidManifest.xml": []byte("placeholder")})
	rBad := multipartUpload(t, srv, "admin-secret-token-0123456789", map[string]string{
		"app": "droid", "kind": "android", "silent": "true",
	}, "bad.apk", badAPK)
	if rBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for malformed APK, got %d", rBad.Code)
	}

	validAPK := makeZipBytes(t, map[string][]byte{
		"AndroidManifest.xml": makeMinimalBinaryAXML("com.example.droid"),
	})

	// 2. Tampered signature rejected (400).
	_ = os.WriteFile(modeFile, []byte("fail"), 0o600)
	rTampered := multipartUpload(t, srv, "admin-secret-token-0123456789", map[string]string{
		"app": "droid", "kind": "android", "silent": "true",
	}, "tampered.apk", validAPK)
	if rTampered.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for failed apksigner verification, got %d (%s)", rTampered.Code, rTampered.Body.String())
	}

	// 3. Untrusted publisher digest rejected (403).
	_ = os.WriteFile(modeFile, []byte("ok"), 0o600)
	_ = os.WriteFile(digestFile, []byte("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"), 0o600)
	rUntrusted := multipartUpload(t, srv, "admin-secret-token-0123456789", map[string]string{
		"app": "droid", "kind": "android", "silent": "true",
	}, "untrusted.apk", validAPK)
	if rUntrusted.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for untrusted APK publisher, got %d (%s)", rUntrusted.Code, rUntrusted.Body.String())
	}

	// 4. Trusted publisher succeeds with SignVerified=true, ignores spoofed bundle_id, and landing/group pages show verified badge.
	_ = os.WriteFile(digestFile, []byte(trustedDigest), 0o600)
	rOK := multipartUpload(t, srv, "admin-secret-token-0123456789", map[string]string{
		"app": "droid", "kind": "android", "bundle_id": "com.spoofed.fake", "silent": "true",
	}, "ok.apk", validAPK)
	if rOK.Code != http.StatusCreated {
		t.Fatalf("expected 201 for verified trusted APK, got %d (%s)", rOK.Code, rOK.Body.String())
	}
	var rel model.ReleaseResponse
	_ = json.Unmarshal(rOK.Body.Bytes(), &rel)
	if !rel.Meta.SignVerified || rel.BundleID != "com.example.droid" {
		t.Fatalf("expected SignVerified=true and parsed package com.example.droid, got %+v (bundle=%q)", rel.Meta, rel.BundleID)
	}
	okLand := httptest.NewRecorder()
	srv.ServeHTTP(okLand, httptest.NewRequest(http.MethodGet, "/r/"+rel.Token, nil))
	if !strings.Contains(okLand.Body.String(), "已验签（发布者符合白名单）") {
		t.Fatalf("expected trusted verified badge on landing page")
	}
	grpBody, _ := json.Marshal(map[string]any{"app": "droid", "tokens": []string{rel.Token}, "silent": true})
	grpReq := httptest.NewRequest(http.MethodPost, "/api/v1/groups", bytes.NewReader(grpBody))
	grpReq.Header.Set("Content-Type", "application/json")
	grpReq.Header.Set("Authorization", "Bearer admin-secret-token-0123456789")
	grpRec := httptest.NewRecorder()
	srv.ServeHTTP(grpRec, grpReq)
	var grp model.ReleaseGroupResponse
	_ = json.Unmarshal(grpRec.Body.Bytes(), &grp)
	grpPage := httptest.NewRecorder()
	srv.ServeHTTP(grpPage, httptest.NewRequest(http.MethodGet, "/g/"+grp.Token, nil))
	if !strings.Contains(grpPage.Body.String(), "已验签·受信任发布者") {
		t.Fatalf("expected trusted verified badge on group page")
	}

	// 5. Without apksigner, v1-marker APK landing page MUST clearly state unverified status (not cryptographically verified).
	unverSrv, _ := newTestServer(t, nil)
	v1MarkerAPK := makeZipBytes(t, map[string][]byte{
		"AndroidManifest.xml":  makeMinimalBinaryAXML("com.example.droid"),
		"META-INF/MANIFEST.MF": []byte("Manifest-Version: 1.0\r\n"),
		"META-INF/CERT.SF":     []byte("Signature-Version: 1.0\r\n"),
		"META-INF/CERT.RSA":    []byte("unverified-sig-marker"),
	})
	rUnver := multipartUpload(t, unverSrv, "admin-secret-token-0123456789", map[string]string{
		"app": "droid", "kind": "android", "silent": "true",
	}, "ok.apk", v1MarkerAPK)
	if rUnver.Code != http.StatusCreated {
		t.Fatalf("upload failed: %d", rUnver.Code)
	}
	var relUnver model.ReleaseResponse
	_ = json.Unmarshal(rUnver.Body.Bytes(), &relUnver)
	if relUnver.Meta.SignVerified {
		t.Fatal("expected SignVerified=false without apksigner")
	}
	landRec := httptest.NewRecorder()
	unverSrv.ServeHTTP(landRec, httptest.NewRequest(http.MethodGet, "/r/"+relUnver.Token, nil))
	if !strings.Contains(landRec.Body.String(), "仅检测到标记（未验签）") {
		t.Fatalf("expected honest unverified badge on landing page, got sign snippet mismatch")
	}
}

func TestSecurity_M12_TestFlightURLRestrictedToAppleInvite(t *testing.T) {
	srv, now := newTestServer(t, nil)

	// 1. JSON API rejects non-Apple HTTPS URL.
	for _, badURL := range []string{
		"https://evil.example.com/join/abc",
		"https://testflight.apple.com.evil.com/join/abc",
		"https://user@testflight.apple.com/join/abc",
		"https://testflight.apple.com:8443/join/abc",
		"https://testflight.apple.com/",
		"http://testflight.apple.com/join/abc",
	} {
		payload, _ := json.Marshal(map[string]any{
			"app": "tfapp", "kind": "ios-testflight", "external_url": badURL, "silent": true,
		})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/releases", bytes.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer admin-secret-token-0123456789")
		rr := httptest.NewRecorder()
		srv.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for rogue TestFlight URL %q, got %d", badURL, rr.Code)
		}
	}

	// 2. Even if a rogue external_url is pre-seeded in DB, landing page & install QR MUST NOT emit it.
	rogueTok, err := model.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	expAt := now.Add(24 * time.Hour)
	if err := srv.store.Create(context.Background(), &model.Release{
		Token:       rogueTok,
		AppSlug:     "tfapp",
		AppName:     "TFApp",
		Kind:        model.KindIOSTestFlight,
		ExternalURL: "https://phishing.example.com/steal",
		CreatedAt:   *now,
		ExpiresAt:   &expAt,
	}); err != nil {
		t.Fatal(err)
	}
	landRec := httptest.NewRecorder()
	srv.ServeHTTP(landRec, httptest.NewRequest(http.MethodGet, "/r/"+rogueTok, nil))
	if strings.Contains(landRec.Body.String(), "phishing.example.com") {
		t.Fatal("landing page rendered rogue non-Apple TestFlight URL!")
	}
	qrRec := httptest.NewRecorder()
	srv.ServeHTTP(qrRec, httptest.NewRequest(http.MethodGet, "/q/"+rogueTok+".png?target=install", nil))
	if qrRec.Code != http.StatusNotFound {
		t.Fatalf("expected install QR endpoint to fail closed (404) for rogue TestFlight URL, got %d", qrRec.Code)
	}
}

func TestSecurity_L01_NoStoreCacheHeadersOnTokenGatedEndpoints(t *testing.T) {
	srv, _ := newTestServer(t, nil)
	zipData := makeZipBytes(t, map[string][]byte{"index.html": []byte("<h1>cache-test</h1>")})
	rec := multipartUpload(t, srv, "admin-secret-token-0123456789", map[string]string{
		"app": "cacheapp", "kind": "web", "silent": "true",
	}, "site.zip", zipData)
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload failed: %d", rec.Code)
	}
	var rel model.ReleaseResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &rel)

	checks := []struct {
		host string
		path string
	}{
		{"drop.example.com", "/r/" + rel.Token},
		{"drop.example.com", "/q/" + rel.Token + ".png"},
		{rel.Token + ".p.example.com", "/"},
	}
	for _, tc := range checks {
		req := httptest.NewRequest(http.MethodGet, "https://"+tc.host+tc.path, nil)
		req.Host = tc.host
		rr := httptest.NewRecorder()
		srv.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("expected 200 for %s%s, got %d", tc.host, tc.path, rr.Code)
		}
		cc := rr.Header().Get("Cache-Control")
		if !strings.Contains(cc, "no-store") {
			t.Fatalf("expected Cache-Control: no-store on %s%s, got %q", tc.host, tc.path, cc)
		}
	}

	// Revoked resource 410 Gone must also send Cache-Control: no-store.
	delReq := httptest.NewRequest(http.MethodDelete, "/api/v1/releases/"+rel.Token, nil)
	delReq.Header.Set("Authorization", "Bearer admin-secret-token-0123456789")
	srv.ServeHTTP(httptest.NewRecorder(), delReq)

	goneRec := httptest.NewRecorder()
	srv.ServeHTTP(goneRec, httptest.NewRequest(http.MethodGet, "/r/"+rel.Token, nil))
	if goneRec.Code != http.StatusGone || !strings.Contains(goneRec.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("expected 410 with Cache-Control: no-store, got code=%d cc=%q", goneRec.Code, goneRec.Header().Get("Cache-Control"))
	}
}

func TestSecurity_Round2_DeepRegressions(t *testing.T) {
	// 1. M-03: Malformed security boolean env var fails Config.Validate().
	t.Setenv("DROPLANE_ADMIN_TOKEN", "valid-admin-token-0123456789")
	t.Setenv("DROPLANE_ADMIN_OIDC_ONLY", "maybe")
	badEnvCfg := DefaultConfig()
	if err := badEnvCfg.Validate(); err == nil {
		t.Fatal("expected malformed DROPLANE_ADMIN_OIDC_ONLY to fail validation")
	}
	t.Setenv("DROPLANE_ADMIN_OIDC_ONLY", "")

	// 2. H-05 / L-02: DataEncryptionKey must not equal AdminToken.
	dupKey := "test-shared-" + strings.Repeat("cd", 10)
	dupKeyCfg := Config{
		BaseURL:           "https://drop.example.com",
		DataDir:           t.TempDir(),
		AdminToken:        dupKey,
		DataEncryptionKey: dupKey,
	}
	if err := dupKeyCfg.Validate(); err == nil {
		t.Fatal("expected DataEncryptionKey == AdminToken to fail validation")
	}

	// 3. M-05: Multi-line X-Forwarded-For + malformed token stops chain traversal;
	// default TrustProxyHeaders=true without TrustedProxyCIDRs does NOT trust arbitrary RFC1918 peer.
	trustTrue := true
	proxySrv, _ := newTestServer(t, func(c *Config) {
		c.TrustProxyHeaders = &trustTrue
		c.TrustedProxyCIDRs = nil
	})
	rRFC1918 := httptest.NewRequest(http.MethodGet, "/admin", nil)
	rRFC1918.RemoteAddr = "10.0.0.5:4444"
	rRFC1918.Header.Set("X-Forwarded-For", "198.51.100.1")
	if got := proxySrv.clientIP(rRFC1918); got != "10.0.0.5" {
		t.Fatalf("expected untrusted RFC1918 peer 10.0.0.5 when TrustedProxyCIDRs is empty, got %q", got)
	}
	rMultiHdr := httptest.NewRequest(http.MethodGet, "/admin", nil)
	rMultiHdr.RemoteAddr = "127.0.0.1:4444"
	rMultiHdr.Header.Add("X-Forwarded-For", "1.1.1.1, bad-token")
	rMultiHdr.Header.Add("X-Forwarded-For", "127.0.0.1")
	// Walking right-to-left: 127.0.0.1 (trusted fallback), then "bad-token" stops traversal (must NOT reach 1.1.1.1).
	if got := proxySrv.clientIP(rMultiHdr); got == "1.1.1.1" {
		t.Fatalf("malformed X-Forwarded-For hop must stop trusting further left entries, got %q", got)
	}

	// 4. M-04: True concurrent two-session password change via HTTP — at most 1 succeeds and the other is revoked/rejected!
	pwSrv, _ := newTestServer(t, func(c *Config) {
		c.AdminUsername = "admin"
		c.AdminPassword = "InitialPassword!2026"
	})
	loginAs := func() (*http.Cookie, string) {
		req := httptest.NewRequest(http.MethodPost, "/admin/login", strings.NewReader(url.Values{
			"username": {"admin"}, "password": {"InitialPassword!2026"},
		}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()
		pwSrv.ServeHTTP(rr, req)
		var sc *http.Cookie
		for _, c := range rr.Result().Cookies() {
			if c.Name == cookieAdminSession {
				sc = c
			}
		}
		secReq := httptest.NewRequest(http.MethodGet, "/admin/security", nil)
		secReq.AddCookie(sc)
		secRec := httptest.NewRecorder()
		pwSrv.ServeHTTP(secRec, secReq)
		return sc, extractCSRFToken(t, secRec.Body.String())
	}
	s1, csrf1 := loginAs()
	s2, csrf2 := loginAs()

	var (
		pwWG      sync.WaitGroup
		pwSuccess atomic.Int32
	)
	runPwUpdate := func(sc *http.Cookie, csrf, newPW string) {
		defer pwWG.Done()
		req := httptest.NewRequest(http.MethodPost, "/admin/security/account", strings.NewReader(url.Values{
			"_csrf":            {csrf},
			"username":         {"admin"},
			"current_password": {"InitialPassword!2026"},
			"new_password":     {newPW},
			"confirm_password": {newPW},
		}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(sc)
		rr := httptest.NewRecorder()
		pwSrv.ServeHTTP(rr, req)
		if rr.Code == http.StatusSeeOther && strings.Contains(rr.Header().Get("Location"), "msg=") {
			pwSuccess.Add(1)
		}
	}
	pwWG.Add(2)
	go runPwUpdate(s1, csrf1, "ConcurrentPassOne!2026")
	go runPwUpdate(s2, csrf2, "ConcurrentPassTwo!2026")
	pwWG.Wait()
	if got := pwSuccess.Load(); got != 1 {
		t.Fatalf("expected exactly 1 concurrent password change to succeed, got %d", got)
	}

	// 4b. M-08: Pre-write web extraction quota enforcement aborts mid-extract when uncompressed exceeds MaxStorageBytes.
	webQuotaSrv, _ := newTestServer(t, func(c *Config) {
		c.MaxStorageBytes = 12 * 1024 // fits compressed ~1 KiB zip, NOT 40 KiB extracted HTML!
	})
	compressibleZip := makeZipBytes(t, map[string][]byte{
		"index.html": bytes.Repeat([]byte("A"), 40*1024),
	})
	wqRec := multipartUpload(t, webQuotaSrv, "admin-secret-token-0123456789", map[string]string{
		"app": "webq", "kind": "web", "silent": "true",
	}, "site.zip", compressibleZip)
	if wqRec.Code != http.StatusInsufficientStorage {
		t.Fatalf("expected 507 Insufficient Storage during web extraction exceeding quota, got %d (%s)", wqRec.Code, wqRec.Body.String())
	}
	webQuotaSrv.quotaMu.Lock()
	wqLeaked := webQuotaSrv.reservedBytes
	webQuotaSrv.quotaMu.Unlock()
	if wqLeaked != 0 {
		t.Fatalf("expected 0 reservedBytes after rejected web extraction, got %d", wqLeaked)
	}

	// 4c. M-08: Leaked orphan file in tmp/ MUST count against MaxStorageBytes even when another upload is reserving.
	orphanTmp := filepath.Join(webQuotaSrv.cfg.DataDir, "tmp", "leaked-orphan.bin")
	if err := os.WriteFile(orphanTmp, bytes.Repeat([]byte("Z"), 10*1024), 0o600); err != nil {
		t.Fatal(err)
	}
	smallZip := makeZipBytes(t, map[string][]byte{
		"index.html": bytes.Repeat([]byte("B"), 4*1024),
	})
	orphanRec := multipartUpload(t, webQuotaSrv, "admin-secret-token-0123456789", map[string]string{
		"app": "webq", "kind": "web", "silent": "true",
	}, "small.zip", smallZip)
	if orphanRec.Code != http.StatusInsufficientStorage {
		t.Fatalf("expected orphan tmp file to count against MaxStorageBytes (507), got %d", orphanRec.Code)
	}

	// 5. L-02: Recovery code STILL authenticates when TOTP secret cannot be decrypted (e.g. rotated encryption key).
	totpSrv, now := newTestServer(t, func(c *Config) {
		c.AdminUsername = "admin"
		c.AdminPassword = "StrongAdminPassword!2026"
		c.DataEncryptionKey = "current-key-0123456789abcdef012345"
	})
	plainRC, rcHashes, err := auth.GenerateRecoveryCodes(4)
	if err != nil {
		t.Fatal(err)
	}
	// Encrypt TOTP secret under a DIFFERENT (lost) key so openTOTPSecret fails.
	unreadableSecret, _ := auth.SealSecret("lost-old-key-0123456789abcdef012345", totpSecretPurpose, "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP")
	if err := totpSrv.store.EnableAdminTOTP(context.Background(), unreadableSecret, 0, rcHashes, *now); err != nil {
		t.Fatal(err)
	}
	lReq := httptest.NewRequest(http.MethodPost, "/admin/login", strings.NewReader(url.Values{
		"username": {"admin"}, "password": {"StrongAdminPassword!2026"},
	}.Encode()))
	lReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	lRec := httptest.NewRecorder()
	totpSrv.ServeHTTP(lRec, lReq)
	var chC *http.Cookie
	for _, c := range lRec.Result().Cookies() {
		if c.Name == cookie2FAChallenge {
			chC = c
		}
	}
	rcReq := httptest.NewRequest(http.MethodPost, "/admin/login/2fa", strings.NewReader(url.Values{"code": {plainRC[0]}}.Encode()))
	rcReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rcReq.AddCookie(chC)
	rcRec := httptest.NewRecorder()
	totpSrv.ServeHTTP(rcRec, rcReq)
	if rcRec.Code != http.StatusSeeOther || rcRec.Header().Get("Location") != "/admin" {
		t.Fatalf("expected recovery code to authenticate even when TOTP key cannot decrypt, got %d loc=%q", rcRec.Code, rcRec.Header().Get("Location"))
	}

	// 6. M-08: Unknown-length streaming (ContentLength = -1) upload exceeding MaxStorageBytes MUST abort with 507.
	tightSrv, _ := newTestServer(t, func(c *Config) {
		c.MaxStorageBytes = 8 * 1024 // 8 KiB cap
	})
	var mpBuf bytes.Buffer
	mw := multipart.NewWriter(&mpBuf)
	_ = mw.WriteField("app", "streamapp")
	_ = mw.WriteField("kind", "web")
	fw, _ := mw.CreateFormFile("file", "big.zip")
	_, _ = fw.Write(bytes.Repeat([]byte("X"), 32*1024)) // 32 KiB > 8 KiB quota
	_ = mw.Close()

	streamReq := httptest.NewRequest(http.MethodPost, "/api/v1/releases", bytes.NewReader(mpBuf.Bytes()))
	streamReq.ContentLength = -1 // simulate unknown-length io.Pipe / chunked stream!
	streamReq.Header.Set("Content-Type", mw.FormDataContentType())
	streamReq.Header.Set("Authorization", "Bearer admin-secret-token-0123456789")
	streamRec := httptest.NewRecorder()
	tightSrv.ServeHTTP(streamRec, streamReq)
	if streamRec.Code != http.StatusInsufficientStorage {
		t.Fatalf("expected 507 Insufficient Storage for unknown-length stream exceeding quota, got %d (%s)", streamRec.Code, streamRec.Body.String())
	}
	tightSrv.quotaMu.Lock()
	leaked := tightSrv.reservedBytes
	tightSrv.quotaMu.Unlock()
	if leaked != 0 {
		t.Fatalf("expected 0 reservedBytes after rejected stream, got %d", leaked)
	}

	// 7. M-01: Admin upload auto-retention MUST NOT evict another uploader's release under the same app.
	const otherTok = "other-uploader-token-0123456789"
	retSrv, _ := newTestServer(t, func(c *Config) {
		c.UploadTokens = []string{otherTok}
		c.MaxReleasesPerApp = 1
	})
	z := makeZipBytes(t, map[string][]byte{"index.html": []byte("<h1>keep</h1>")})
	otherRec := multipartUpload(t, retSrv, otherTok, map[string]string{
		"app": "sharedapp", "kind": "web", "silent": "true",
	}, "site.zip", z)
	if otherRec.Code != http.StatusCreated {
		t.Fatalf("other upload failed: %d", otherRec.Code)
	}
	var otherRel model.ReleaseResponse
	_ = json.Unmarshal(otherRec.Body.Bytes(), &otherRel)

	// Admin uploads two builds to the same app -> should evict admin's own older build, NEVER otherRel!
	for i := 0; i < 2; i++ {
		admRec := multipartUpload(t, retSrv, "admin-secret-token-0123456789", map[string]string{
			"app": "sharedapp", "kind": "web", "silent": "true",
		}, "site.zip", z)
		if admRec.Code != http.StatusCreated {
			t.Fatalf("admin upload %d failed: %d", i, admRec.Code)
		}
	}
	checkOther := httptest.NewRecorder()
	retSrv.ServeHTTP(checkOther, httptest.NewRequest(http.MethodGet, "/r/"+otherRel.Token, nil))
	if checkOther.Code != http.StatusOK {
		t.Fatalf("expected other uploader's release to survive admin auto-retention, got %d", checkOther.Code)
	}
}

func TestSecurity_Round4_QuotaOrphanReservation_OIDCLog_M10MetadataAndLogSanitization(t *testing.T) {
	// 1. B-03: Exact orphan + concurrent unwritten reservation counterexample:
	// MaxStorageBytes = 100 KiB, orphan file in tmp/ = 30 KiB, Request A holds 50 KiB unwritten reservation,
	// Request B requests 40 KiB -> 30 + 50 + 40 = 120 KiB > 100 KiB MUST reject with 507!
	qSrv, _ := newTestServer(t, func(c *Config) {
		c.MaxStorageBytes = 100 * 1024
	})
	orphanFile := filepath.Join(qSrv.cfg.DataDir, "tmp", "untracked-orphan.bin")
	if err := os.WriteFile(orphanFile, bytes.Repeat([]byte("O"), 30*1024), 0o600); err != nil {
		t.Fatal(err)
	}
	reqARes, err := qSrv.reserveQuota(context.Background(), 50*1024)
	if err != nil {
		t.Fatalf("expected Request A 50 KiB reservation (30+50=80 <= 100) to succeed, got %v", err)
	}
	defer reqARes.Release()

	// Request B tries to reserve 40 KiB (or upload 40 KiB): MUST fail with errQuotaExceeded!
	if _, err := qSrv.reserveQuota(context.Background(), 40*1024); !errors.Is(err, errQuotaExceeded) {
		t.Fatalf("expected Request B 40 KiB reservation to fail errQuotaExceeded (30+50+40=120 > 100), got %v", err)
	}
	// Request C for 20 KiB (30+50+20=100 <= 100) succeeds!
	reqCRes, err := qSrv.reserveQuota(context.Background(), 20*1024)
	if err != nil {
		t.Fatalf("expected Request C 20 KiB reservation (30+50+20=100) to succeed, got %v", err)
	}
	reqCRes.Release()
	reqARes.Release()

	// 2. B-03: MinFreeDiskBytes volume safety margin (covering SQLite/WAL/OS headroom) rejects upload with 507.
	diskSrv, _ := newTestServer(t, func(c *Config) {
		c.MaxStorageBytes = 10 << 20
		c.MinFreeDiskBytes = 100 * 1024
	})
	diskSrv.freeDiskBytesFn = func(string) (int64, error) {
		return 102 * 1024, nil // only 2 KiB above MinFreeDiskBytes
	}
	bigZip := makeZipBytes(t, map[string][]byte{"index.html": bytes.Repeat([]byte("D"), 16*1024)})
	diskRec := multipartUpload(t, diskSrv, "admin-secret-token-0123456789", map[string]string{
		"app": "diskapp", "kind": "web", "silent": "true",
	}, "site.zip", bigZip)
	if diskRec.Code != http.StatusInsufficientStorage {
		t.Fatalf("expected 507 when volume free disk space would breach MinFreeDiskBytes, got %d (%s)", diskRec.Code, diskRec.Body.String())
	}

	// 3. B-03: Server zsign hard output limit aborts runaway output with 507 Insufficient Storage.
	tmp := t.TempDir()
	runawayZSign := filepath.Join(tmp, "runaway-zsign.sh")
	_ = os.WriteFile(runawayZSign, []byte(`#!/bin/sh
OUT=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) OUT="$2"; shift 2 ;;
    -k|-c|-m|-b|-n|-z|-t) shift 2 ;;
    *) shift ;;
  esac
done
dd if=/dev/zero of="$OUT" bs=1024 count=512 2>/dev/null
`), 0o700)
	provXML, _ := plist.MarshalIndent(map[string]any{
		"Name":           "Quota Profile",
		"TeamName":       "Quota Team",
		"TeamIdentifier": []string{"TEAM123456"},
		"ExpirationDate": time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC),
		"Entitlements":   map[string]any{"application-identifier": "TEAM123456.com.corp.*"},
	}, plist.XMLFormat, "  ")
	provPath := filepath.Join(tmp, "q.mobileprovision")
	keyPath := filepath.Join(tmp, "q.pem")
	_ = os.WriteFile(provPath, append([]byte("CMS"), provXML...), 0o600)
	_ = os.WriteFile(keyPath, []byte("dummy"), 0o600)
	zQuotaSrv, _ := newTestServer(t, func(c *Config) {
		c.MaxStorageBytes = 128 * 1024 // tight quota so zsignBudget < 128 KiB, while runaway writes 512 KiB
		c.ZSign = signer.ZSignConfig{
			BinaryPath:    runawayZSign,
			P12Path:       keyPath,
			ProvisionPath: provPath,
		}
	})
	ipaBytes := makeSignedAdHocIPA(t, "com.corp.quota")
	zqRec := multipartUpload(t, zQuotaSrv, "admin-secret-token-0123456789", map[string]string{
		"app": "zquota", "kind": "ios-adhoc", "resign": "true", "silent": "true",
	}, "in.ipa", ipaBytes)
	if zqRec.Code != http.StatusInsufficientStorage {
		t.Fatalf("expected 507 Insufficient Storage when runaway zsign exceeds hard output cap, got %d (%s)", zqRec.Code, zqRec.Body.String())
	}

	// 3b. B-03: Highly compressible IPA ZIP bomb (compressed ~2 KiB, uncompressed 256 KiB > MaxStorageBytes 128 KiB)
	// MUST be rejected upfront with 507 BEFORE zsign is ever executed!
	zsignMarker := filepath.Join(tmp, "zsign-should-not-run.log")
	sentinelZSign := filepath.Join(tmp, "sentinel-zsign.sh")
	_ = os.WriteFile(sentinelZSign, []byte("#!/bin/sh\necho RAN > \""+zsignMarker+"\"\nexit 1\n"), 0o700)
	zBombSrv, _ := newTestServer(t, func(c *Config) {
		c.MaxStorageBytes = 128 * 1024
		c.ZSign = signer.ZSignConfig{
			BinaryPath:    sentinelZSign,
			P12Path:       keyPath,
			ProvisionPath: provPath,
		}
	})
	infoPlistBomb, _ := plist.Marshal(map[string]any{
		"CFBundleDisplayName":        "BombApp",
		"CFBundleIdentifier":         "com.corp.bomb",
		"CFBundleShortVersionString": "1.0",
		"CFBundleVersion":            "1",
	}, plist.BinaryFormat)
	bombIPA := makeZipBytes(t, map[string][]byte{
		"Payload/Bomb.app/Info.plist": infoPlistBomb,
		"Payload/Bomb.app/zeros.bin":  bytes.Repeat([]byte{0}, 256*1024),
	})
	bombRec := multipartUpload(t, zBombSrv, "admin-secret-token-0123456789", map[string]string{
		"app": "zbomb", "kind": "ios-adhoc", "resign": "true", "silent": "true",
	}, "bomb.ipa", bombIPA)
	if bombRec.Code != http.StatusInsufficientStorage {
		t.Fatalf("expected 507 for compressed IPA ZIP bomb before resign, got %d (%s)", bombRec.Code, bombRec.Body.String())
	}
	if _, err := os.Stat(zsignMarker); !os.IsNotExist(err) {
		t.Fatal("zsign was executed despite compressed IPA uncompressed size exceeding quota!")
	}

	// 4. H-04: OIDC callback MUST NOT log raw untrusted IdP ?error= query text (maps to strict allowlist).
	var logBuf bytes.Buffer
	origLogOut := log.Writer()
	log.SetOutput(&logBuf)
	defer log.SetOutput(origLogOut)

	oidcSrv, _ := newTestServer(t, func(c *Config) {
		c.OIDC = auth.OIDCConfig{
			Issuer:          "https://idp.example.com",
			ClientID:        "droplane-web",
			ClientSecret:    "oidc-client-secret-0123456789",
			AllowedSubjects: []string{"sub-1"},
		}
	})
	cbReq := httptest.NewRequest(http.MethodGet, "/admin/auth/oidc/callback?error="+url.QueryEscape("secret-attacker-payload\nFORGED_LOG_LINE"), nil)
	cbRec := httptest.NewRecorder()
	oidcSrv.ServeHTTP(cbRec, cbReq)
	if cbRec.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 redirect on OIDC error callback, got %d", cbRec.Code)
	}
	if strings.Contains(logBuf.String(), "secret-attacker-payload") || strings.Contains(logBuf.String(), "FORGED_LOG_LINE") {
		t.Fatalf("untrusted IdP error query leaked into server logs: %s", logBuf.String())
	}
	if !strings.Contains(logBuf.String(), "unrecognized_error_code") {
		t.Fatalf("expected canonical unrecognized_error_code in OIDC log, got: %s", logBuf.String())
	}

	// 5. M-10: Post-delete ClearReleaseFileSize failure MUST NOT be silently ignored by batch/API/admin/retention callers,
	// AND filesystem errors containing DataDir + full 26-char release token MUST be sanitized in GC & retention logs.
	m10Srv, _ := newTestServer(t, func(c *Config) {
		c.MaxReleasesPerApp = 1
	})
	zipData := makeZipBytes(t, map[string][]byte{"index.html": []byte("<h1>m10</h1>")})
	up1 := multipartUpload(t, m10Srv, "admin-secret-token-0123456789", map[string]string{
		"app": "m10app", "kind": "web", "silent": "true",
	}, "v1.zip", zipData)
	if up1.Code != http.StatusCreated {
		t.Fatalf("upload 1 failed: %d", up1.Code)
	}
	var rel1 model.ReleaseResponse
	_ = json.Unmarshal(up1.Body.Bytes(), &rel1)

	// Simulate post-delete DB ClearReleaseFileSize failure on API DELETE.
	m10Srv.clearFileSizeFn = func(context.Context, string) error {
		return fmt.Errorf("db busy updating %s/artifacts/%s", m10Srv.cfg.DataDir, rel1.Token)
	}
	delReq := httptest.NewRequest(http.MethodDelete, "/api/v1/releases/"+rel1.Token, nil)
	delReq.Header.Set("Authorization", "Bearer admin-secret-token-0123456789")
	delRec := httptest.NewRecorder()
	m10Srv.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusOK {
		t.Fatalf("delete api failed: %d", delRec.Code)
	}
	var delResp map[string]any
	_ = json.Unmarshal(delRec.Body.Bytes(), &delResp)
	if delResp["status"] != "revoked_pending_cleanup" || delResp["files_deleted"] != true || delResp["metadata_cleared"] != false {
		t.Fatalf("expected revoked_pending_cleanup with files_deleted=true metadata_cleared=false, got %+v", delResp)
	}

	// Simulate post-delete DB failure in RevokeBatchDetailed AND Admin UI POST /admin/revoke/{tok} + /admin/revoke-batch.
	up2 := multipartUpload(t, m10Srv, "admin-secret-token-0123456789", map[string]string{
		"app": "m10batch", "kind": "web", "silent": "true",
	}, "v2.zip", zipData)
	var rel2 model.ReleaseResponse
	_ = json.Unmarshal(up2.Body.Bytes(), &rel2)
	batchRes := m10Srv.RevokeBatchDetailed(context.Background(), []string{rel2.Token})
	if batchRes.Revoked != 1 || batchRes.FilesDeleted != 1 || len(batchRes.PendingCleanup) != 0 || len(batchRes.PendingMetadataCleanup) != 1 || batchRes.PendingMetadataCleanup[0] != rel2.Token {
		t.Fatalf("expected RevokeBatchDetailed to surface post-delete DB metadata failure in PendingMetadataCleanup (not PendingCleanup), got %+v", batchRes)
	}

	up2b := multipartUpload(t, m10Srv, "admin-secret-token-0123456789", map[string]string{
		"app": "m10batchui", "kind": "web", "silent": "true",
	}, "v2b.zip", zipData)
	var rel2b model.ReleaseResponse
	_ = json.Unmarshal(up2b.Body.Bytes(), &rel2b)

	up3 := multipartUpload(t, m10Srv, "admin-secret-token-0123456789", map[string]string{
		"app": "m10admin", "kind": "web", "silent": "true",
	}, "v3.zip", zipData)
	var rel3 model.ReleaseResponse
	_ = json.Unmarshal(up3.Body.Bytes(), &rel3)
	admLoginReq := httptest.NewRequest(http.MethodPost, "/admin/login", strings.NewReader(url.Values{"token": {"admin-secret-token-0123456789"}}.Encode()))
	admLoginReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	admLoginRec := httptest.NewRecorder()
	m10Srv.ServeHTTP(admLoginRec, admLoginReq)
	var admCookie *http.Cookie
	for _, c := range admLoginRec.Result().Cookies() {
		if c.Name == cookieAdminSession {
			admCookie = c
		}
	}
	if admCookie == nil {
		t.Fatalf("expected admin session cookie after token login, got %d", admLoginRec.Code)
	}
	admPage := httptest.NewRecorder()
	admGet := httptest.NewRequest(http.MethodGet, "/admin", nil)
	admGet.AddCookie(admCookie)
	m10Srv.ServeHTTP(admPage, admGet)
	csrfTok := extractCSRFToken(t, admPage.Body.String())
	admRevReq := httptest.NewRequest(http.MethodPost, "/admin/revoke/"+rel3.Token, strings.NewReader(url.Values{"_csrf": {csrfTok}}.Encode()))
	admRevReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	admRevReq.AddCookie(admCookie)
	admRevRec := httptest.NewRecorder()
	m10Srv.ServeHTTP(admRevRec, admRevReq)
	if !strings.Contains(admRevRec.Header().Get("Location"), "err=") {
		t.Fatalf("expected admin revoke to report err= when ClearReleaseFileSize fails, got Location=%q", admRevRec.Header().Get("Location"))
	}

	// Verify admin batch revoke distinguishes metadata-only failure from pending disk deletion.
	admBatchReq := httptest.NewRequest(http.MethodPost, "/admin/revoke-batch", strings.NewReader(url.Values{
		"_csrf":  {csrfTok},
		"tokens": {rel2b.Token},
	}.Encode()))
	admBatchReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	admBatchReq.AddCookie(admCookie)
	admBatchRec := httptest.NewRecorder()
	m10Srv.ServeHTTP(admBatchRec, admBatchReq)
	batchLoc, _ := url.QueryUnescape(admBatchRec.Header().Get("Location"))
	if !strings.Contains(batchLoc, "文件已删但空间记录待 GC 更新") || strings.Contains(batchLoc, "待 GC 删盘") {
		t.Fatalf("expected admin batch revoke to report metadata cleanup (not disk deletion), got Location=%q", batchLoc)
	}

	// Verify log sanitization: inject removeDirFn returning raw DataDir + full 26-char release token.
	m10Srv.clearFileSizeFn = m10Srv.store.ClearReleaseFileSize
	up4 := multipartUpload(t, m10Srv, "admin-secret-token-0123456789", map[string]string{
		"app": "m10log", "kind": "web", "silent": "true",
	}, "v4.zip", zipData)
	var rel4 model.ReleaseResponse
	_ = json.Unmarshal(up4.Body.Bytes(), &rel4)

	m10Srv.removeDirFn = func(dir string) error {
		return fmt.Errorf("unlinkat %s: permission denied", dir)
	}
	logBuf.Reset()
	// Trigger auto-retention by uploading a 2nd release for the same app (MaxReleasesPerApp=1).
	up5 := multipartUpload(t, m10Srv, "admin-secret-token-0123456789", map[string]string{
		"app": "m10log", "kind": "web", "silent": "true",
	}, "v5.zip", zipData)
	if up5.Code != http.StatusCreated {
		t.Fatalf("upload 5 failed: %d", up5.Code)
	}
	_, _, gcErr := m10Srv.RunGC(context.Background())
	if gcErr == nil {
		t.Fatal("expected GC error when removeDirFn fails")
	}
	combined := logBuf.String() + " " + gcErr.Error()
	if strings.Contains(combined, rel4.Token) {
		t.Fatalf("full 26-char release token %q leaked into GC/retention logs: %s", rel4.Token, combined)
	}
	if strings.Contains(combined, m10Srv.cfg.DataDir) {
		t.Fatalf("raw DataDir path %q leaked into GC/retention logs: %s", m10Srv.cfg.DataDir, combined)
	}
}
