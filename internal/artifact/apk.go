package artifact

import (
	"archive/zip"
	"bytes"
	"fmt"
	"image/png"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/shogo82148/androidbinary/apk"
)

// APKInfo holds metadata extracted from an Android .apk package.
type APKInfo struct {
	AppName     string
	PackageName string
	VersionName string
	VersionCode string
	MinSDK      string
	TargetSDK   string
	SignType    string // signed or unsigned
	IconPNG     []byte
}

// ParseAPK extracts Android manifest metadata, signature presence, and app icon from an APK.
func ParseAPK(apkPath string) (*APKInfo, error) {
	// Verify it is a valid ZIP containing AndroidManifest.xml first.
	signed, hasManifest, err := inspectAPKZip(apkPath)
	if err != nil {
		return nil, fmt.Errorf("open apk archive: %w", err)
	}
	if !hasManifest {
		return nil, fmt.Errorf("invalid apk: AndroidManifest.xml not found")
	}

	out := &APKInfo{
		SignType: "unsigned",
	}
	if signed {
		out.SignType = "signed"
	}

	pkg, err := apk.OpenFile(apkPath)
	if err != nil {
		// Return partial info if binary AXML parser fails on an unusual APK, rather than crashing.
		return out, fmt.Errorf("parse apk manifest: %w", err)
	}
	defer pkg.Close()

	out.PackageName = pkg.PackageName()
	m := pkg.Manifest()
	if v, err := m.VersionName.String(); err == nil {
		out.VersionName = strings.TrimSpace(v)
	}
	if vc, err := m.VersionCode.Int32(); err == nil && vc > 0 {
		out.VersionCode = strconv.FormatInt(int64(vc), 10)
	}
	if minSDK, err := m.SDK.Min.Int32(); err == nil && minSDK > 0 {
		out.MinSDK = strconv.FormatInt(int64(minSDK), 10)
	}
	if targetSDK, err := m.SDK.Target.Int32(); err == nil && targetSDK > 0 {
		out.TargetSDK = strconv.FormatInt(int64(targetSDK), 10)
	}
	if label, err := pkg.Label(nil); err == nil {
		out.AppName = strings.TrimSpace(label)
	}
	if img, err := pkg.Icon(nil); err == nil && img != nil {
		var buf bytes.Buffer
		if err := png.Encode(&buf, img); err == nil {
			out.IconPNG = buf.Bytes()
		}
	}
	return out, nil
}

func inspectAPKZip(apkPath string) (signed bool, hasManifest bool, err error) {
	zr, err := zip.OpenReader(apkPath)
	if err != nil {
		return false, false, err
	}
	defer zr.Close()

	for _, f := range zr.File {
		name := f.Name
		if name == "AndroidManifest.xml" {
			hasManifest = true
		}
		upper := strings.ToUpper(name)
		if strings.HasPrefix(upper, "META-INF/") &&
			(strings.HasSuffix(upper, ".RSA") || strings.HasSuffix(upper, ".DSA") || strings.HasSuffix(upper, ".EC")) {
			signed = true
		}
	}

	// Also detect APK Signature Scheme v2/v3 ("APK Sig Block 42") when v1 META-INF signature is omitted.
	if !signed {
		if ok, _ := hasAPKSigBlockV2(apkPath); ok {
			signed = true
		}
	}
	return signed, hasManifest, nil
}

func hasAPKSigBlockV2(apkPath string) (bool, error) {
	f, err := os.Open(apkPath)
	if err != nil {
		return false, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return false, err
	}
	size := fi.Size()
	// Scan tail up to 512 KiB for the v2/v3 magic marker "APK Sig Block 42".
	window := int64(512 << 10)
	if size < window {
		window = size
	}
	buf := make([]byte, window)
	if _, err := f.ReadAt(buf, size-window); err != nil && err != io.EOF {
		return false, err
	}
	return bytes.Contains(buf, []byte("APK Sig Block 42")), nil
}
