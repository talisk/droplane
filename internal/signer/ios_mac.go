package signer

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"howett.net/plist"

	"github.com/talisk/droplane/internal/artifact"
)

// IOSOptions configures local macOS signing, packaging, and TestFlight upload.
type IOSOptions struct {
	TeamID            string
	SigningIdentity   string // e.g. "Apple Distribution: Name (TEAMID)" or SHA-1 hash
	ProvisionProfile  string // path to .mobileprovision for manual Ad-Hoc signing
	EntitlementsPath  string // optional custom entitlements.plist for TrollStore
	ASCKeyID          string // App Store Connect API Key ID
	ASCIssuerID       string // App Store Connect API Issuer UUID
	ASCKeyPath        string // path to AuthKey_<KeyID>.p8
	ForceResign       bool
	DryRun            bool
}

// PreparedArtifact describes a signed/packaged output ready for upload.
type PreparedArtifact struct {
	Path        string
	CleanupDir  string // non-empty when caller should os.RemoveAll(CleanupDir)
	AppName     string
	BundleID    string
	Version     string
	BuildNumber string
	SignType    string
}

// Cleanup removes any temporary workspace created during preparation.
func (p *PreparedArtifact) Cleanup() {
	if p != nil && p.CleanupDir != "" {
		_ = os.RemoveAll(p.CleanupDir)
	}
}

// PrepareAdHocIPA converts an .xcarchive, .app, or .ipa into an Ad-Hoc signed .ipa.
func PrepareAdHocIPA(ctx context.Context, inputPath string, opts IOSOptions) (*PreparedArtifact, error) {
	lower := strings.ToLower(inputPath)

	// Fast path: already an Ad-Hoc/Enterprise signed IPA and caller didn't force re-sign.
	if strings.HasSuffix(lower, ".ipa") && !opts.ForceResign {
		info, err := artifact.ParseIPA(inputPath)
		if err != nil {
			return nil, fmt.Errorf("inspect ipa: %w", err)
		}
		if info.SignType == "ad-hoc" || info.SignType == "enterprise" {
			return &PreparedArtifact{
				Path:        inputPath,
				AppName:     info.AppName,
				BundleID:    info.BundleID,
				Version:     info.Version,
				BuildNumber: info.BuildNumber,
				SignType:    info.SignType,
			}, nil
		}
		if opts.SigningIdentity == "" && opts.ProvisionProfile == "" {
			return nil, fmt.Errorf("ipa %q has sign_type=%q (not ad-hoc/enterprise); pass --sign-identity and --profile to re-sign locally, or --resign-remote to sign on server", inputPath, info.SignType)
		}
	}

	if runtime.GOOS != "darwin" {
		return nil, fmt.Errorf("local iOS Ad-Hoc signing requires macOS (or pass --resign-remote to sign on Linux server with zsign)")
	}

	workDir, err := os.MkdirTemp("", "droplane-adhoc-*")
	if err != nil {
		return nil, err
	}
	cleanupOnErr := true
	defer func() {
		if cleanupOnErr {
			_ = os.RemoveAll(workDir)
		}
	}()

	var outIPA string
	switch {
	case strings.HasSuffix(lower, ".xcarchive"):
		outIPA, err = exportArchive(ctx, inputPath, workDir, "release-testing", opts)
		if err != nil {
			// Fallback to legacy "ad-hoc" method name for older Xcode versions.
			outIPA, err = exportArchive(ctx, inputPath, workDir, "ad-hoc", opts)
		}
		if err != nil {
			return nil, fmt.Errorf("export ad-hoc ipa from xcarchive: %w", err)
		}

	case strings.HasSuffix(lower, ".ipa") || strings.HasSuffix(lower, ".app"):
		appDir, err := extractOrCopyAppBundle(inputPath, filepath.Join(workDir, "Payload"))
		if err != nil {
			return nil, err
		}
		if err := codesignAdHocApp(ctx, appDir, workDir, opts); err != nil {
			return nil, err
		}
		outIPA = filepath.Join(workDir, strings.TrimSuffix(filepath.Base(appDir), ".app")+"-adhoc.ipa")
		if err := zipPayloadDir(filepath.Join(workDir, "Payload"), outIPA); err != nil {
			return nil, err
		}

	default:
		return nil, fmt.Errorf("unsupported iOS Ad-Hoc input %q (expected .xcarchive, .ipa, or .app)", inputPath)
	}

	info, err := artifact.ParseIPA(outIPA)
	if err != nil {
		return nil, fmt.Errorf("verify signed ipa: %w", err)
	}
	cleanupOnErr = false
	return &PreparedArtifact{
		Path:        outIPA,
		CleanupDir:  workDir,
		AppName:     info.AppName,
		BundleID:    info.BundleID,
		Version:     info.Version,
		BuildNumber: info.BuildNumber,
		SignType:    info.SignType,
	}, nil
}

// PrepareTrollStorePackage converts an .xcarchive, .app, .ipa, or .tipa into a TrollStore-ready .tipa:
// removes expiring embedded.mobileprovision, preserves entitlements, and applies ad-hoc pseudo-signing.
func PrepareTrollStorePackage(ctx context.Context, inputPath string, opts IOSOptions) (*PreparedArtifact, error) {
	lower := strings.ToLower(inputPath)

	// Fast path: already a .tipa without forcing re-pack.
	if strings.HasSuffix(lower, ".tipa") && !opts.ForceResign && opts.EntitlementsPath == "" {
		info, err := artifact.ParseIPA(inputPath)
		if err != nil {
			return nil, fmt.Errorf("inspect tipa: %w", err)
		}
		return &PreparedArtifact{
			Path:        inputPath,
			AppName:     info.AppName,
			BundleID:    info.BundleID,
			Version:     info.Version,
			BuildNumber: info.BuildNumber,
			SignType:    "trollstore",
		}, nil
	}

	workDir, err := os.MkdirTemp("", "droplane-troll-*")
	if err != nil {
		return nil, err
	}
	cleanupOnErr := true
	defer func() {
		if cleanupOnErr {
			_ = os.RemoveAll(workDir)
		}
	}()

	payloadDir := filepath.Join(workDir, "Payload")
	appDir, err := extractOrCopyAppBundle(inputPath, payloadDir)
	if err != nil {
		return nil, err
	}

	// Strip embedded.mobileprovision so iOS/TrollStore never treats it as an expiring profile app.
	_ = os.Remove(filepath.Join(appDir, "embedded.mobileprovision"))

	// Determine entitlements to preserve during pseudo-signing.
	entPath := opts.EntitlementsPath
	if entPath == "" && runtime.GOOS == "darwin" {
		if extracted, err := dumpEntitlements(ctx, appDir, filepath.Join(workDir, "entitlements.plist")); err == nil && extracted != "" {
			entPath = extracted
		}
	}

	if err := pseudoSignAppForTrollStore(ctx, appDir, entPath); err != nil {
		return nil, err
	}

	baseName := strings.TrimSuffix(filepath.Base(appDir), ".app")
	outTIPA := filepath.Join(workDir, baseName+".tipa")
	if err := zipPayloadDir(payloadDir, outTIPA); err != nil {
		return nil, err
	}

	info, err := artifact.ParseIPA(outTIPA)
	if err != nil {
		return nil, fmt.Errorf("verify tipa: %w", err)
	}
	cleanupOnErr = false
	return &PreparedArtifact{
		Path:        outTIPA,
		CleanupDir:  workDir,
		AppName:     info.AppName,
		BundleID:    info.BundleID,
		Version:     info.Version,
		BuildNumber: info.BuildNumber,
		SignType:    "trollstore",
	}, nil
}

// UploadToTestFlight exports (if .xcarchive) and uploads an App Store IPA via xcrun altool using ASC API Key.
func UploadToTestFlight(ctx context.Context, inputPath string, opts IOSOptions) (*PreparedArtifact, error) {
	if runtime.GOOS != "darwin" {
		return nil, fmt.Errorf("TestFlight upload via xcrun altool requires macOS with Xcode command-line tools")
	}
	if opts.ASCKeyID == "" || opts.ASCIssuerID == "" {
		return nil, fmt.Errorf("TestFlight upload requires App Store Connect API Key ID (--asc-key-id) and Issuer ID (--asc-issuer-id)")
	}

	workDir, err := os.MkdirTemp("", "droplane-tf-*")
	if err != nil {
		return nil, err
	}
	cleanupOnErr := true
	defer func() {
		if cleanupOnErr {
			_ = os.RemoveAll(workDir)
		}
	}()

	ipaPath := inputPath
	lower := strings.ToLower(inputPath)
	if strings.HasSuffix(lower, ".xcarchive") {
		exported, err := exportArchive(ctx, inputPath, workDir, "app-store-connect", opts)
		if err != nil {
			exported, err = exportArchive(ctx, inputPath, workDir, "app-store", opts)
		}
		if err != nil {
			return nil, fmt.Errorf("export app-store ipa from xcarchive: %w", err)
		}
		ipaPath = exported
	} else if !strings.HasSuffix(lower, ".ipa") {
		return nil, fmt.Errorf("unsupported TestFlight input %q (expected .xcarchive or .ipa)", inputPath)
	}

	info, err := artifact.ParseIPA(ipaPath)
	if err != nil {
		return nil, fmt.Errorf("inspect ipa before TestFlight upload: %w", err)
	}

	if !opts.DryRun {
		if err := runAltoolUpload(ctx, ipaPath, opts); err != nil {
			return nil, err
		}
	}

	cleanupOnErr = false
	return &PreparedArtifact{
		Path:        ipaPath,
		CleanupDir:  workDir,
		AppName:     info.AppName,
		BundleID:    info.BundleID,
		Version:     info.Version,
		BuildNumber: info.BuildNumber,
		SignType:    "testflight",
	}, nil
}

func runAltoolUpload(ctx context.Context, ipaPath string, opts IOSOptions) error {
	args := []string{
		"altool", "--upload-package", ipaPath,
		"--type", "ios",
		"--apiKey", opts.ASCKeyID,
		"--apiIssuer", opts.ASCIssuerID,
	}
	cmd := exec.CommandContext(ctx, "xcrun", args...)
	cmd.Env = os.Environ()
	if opts.ASCKeyPath != "" {
		keyDir := filepath.Dir(opts.ASCKeyPath)
		cmd.Env = append(cmd.Env, "API_PRIVATE_KEYS_DIR="+keyDir)
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		// Fallback to --upload-app if older Xcode doesn't recognize --upload-package flags.
		fallbackArgs := []string{
			"altool", "--upload-app",
			"-f", ipaPath,
			"-t", "ios",
			"--apiKey", opts.ASCKeyID,
			"--apiIssuer", opts.ASCIssuerID,
		}
		cmd2 := exec.CommandContext(ctx, "xcrun", fallbackArgs...)
		cmd2.Env = cmd.Env
		var out2 bytes.Buffer
		cmd2.Stdout = &out2
		cmd2.Stderr = &out2
		if err2 := cmd2.Run(); err2 != nil {
			return fmt.Errorf("xcrun altool upload failed: %w\n%s", err, strings.TrimSpace(out.String()))
		}
	}
	return nil
}

func exportArchive(ctx context.Context, archivePath, workDir, method string, opts IOSOptions) (string, error) {
	exportOpts := map[string]any{
		"method":      method,
		"destination": "export",
	}
	if opts.TeamID != "" {
		exportOpts["teamID"] = opts.TeamID
	}
	if opts.ProvisionProfile != "" && opts.SigningIdentity != "" {
		exportOpts["signingStyle"] = "manual"
		exportOpts["signingCertificate"] = opts.SigningIdentity
		if raw, err := os.ReadFile(opts.ProvisionProfile); err == nil {
			if prov, err := artifact.ParseMobileProvision(raw); err == nil {
				if appID, ok := prov.Entitlements["application-identifier"].(string); ok {
					// Strip "<TEAMID>." prefix to derive bundle ID.
					if dot := strings.IndexByte(appID, '.'); dot >= 0 && dot+1 < len(appID) {
						bundleID := appID[dot+1:]
						exportOpts["provisioningProfiles"] = map[string]string{
							bundleID: prov.Name,
						}
					}
				}
			}
		}
	} else {
		exportOpts["signingStyle"] = "automatic"
	}

	plistBytes, err := plist.MarshalIndent(exportOpts, plist.XMLFormat, "  ")
	if err != nil {
		return "", err
	}
	optsPath := filepath.Join(workDir, "ExportOptions-"+method+".plist")
	if err := os.WriteFile(optsPath, plistBytes, 0o600); err != nil {
		return "", err
	}

	exportDir := filepath.Join(workDir, "export-"+method)
	args := []string{
		"-exportArchive",
		"-archivePath", archivePath,
		"-exportOptionsPlist", optsPath,
		"-exportPath", exportDir,
	}
	if opts.ProvisionProfile == "" {
		args = append(args, "-allowProvisioningUpdates")
	}
	if opts.ASCKeyPath != "" && opts.ASCKeyID != "" && opts.ASCIssuerID != "" {
		args = append(args,
			"-authenticationKeyPath", opts.ASCKeyPath,
			"-authenticationKeyID", opts.ASCKeyID,
			"-authenticationKeyIssuerID", opts.ASCIssuerID,
		)
	}

	cmd := exec.CommandContext(ctx, "xcodebuild", args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("xcodebuild -exportArchive (%s) failed: %w\n%s", method, err, strings.TrimSpace(out.String()))
	}

	matches, err := filepath.Glob(filepath.Join(exportDir, "*.ipa"))
	if err != nil || len(matches) == 0 {
		return "", fmt.Errorf("xcodebuild export succeeded but no .ipa found in %s", exportDir)
	}
	return matches[0], nil
}

func codesignAdHocApp(ctx context.Context, appDir, workDir string, opts IOSOptions) error {
	if opts.SigningIdentity == "" || opts.ProvisionProfile == "" {
		return fmt.Errorf("manual Ad-Hoc re-signing requires both --sign-identity and --profile (.mobileprovision)")
	}
	provRaw, err := os.ReadFile(opts.ProvisionProfile)
	if err != nil {
		return fmt.Errorf("read provisioning profile: %w", err)
	}
	prov, err := artifact.ParseMobileProvision(provRaw)
	if err != nil {
		return fmt.Errorf("parse provisioning profile: %w", err)
	}
	if err := os.WriteFile(filepath.Join(appDir, "embedded.mobileprovision"), provRaw, 0o644); err != nil {
		return fmt.Errorf("embed provisioning profile: %w", err)
	}

	entPath := filepath.Join(workDir, "adhoc-entitlements.plist")
	entBytes, err := plist.MarshalIndent(prov.Entitlements, plist.XMLFormat, "  ")
	if err != nil {
		return fmt.Errorf("encode profile entitlements: %w", err)
	}
	if err := os.WriteFile(entPath, entBytes, 0o600); err != nil {
		return err
	}

	// Sign nested frameworks / dylibs first.
	for _, sub := range []string{"Frameworks", "PlugIns"} {
		subDir := filepath.Join(appDir, sub)
		entries, err := os.ReadDir(subDir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			target := filepath.Join(subDir, e.Name())
			if err := runCodesign(ctx, opts.SigningIdentity, "", target); err != nil {
				return fmt.Errorf("codesign nested %s: %w", e.Name(), err)
			}
		}
	}
	return runCodesign(ctx, opts.SigningIdentity, entPath, appDir)
}

func pseudoSignAppForTrollStore(ctx context.Context, appDir, entPath string) error {
	// Prefer native macOS `codesign -s -` when on Darwin; fall back to `ldid` on Linux/macOS.
	if runtime.GOOS == "darwin" {
		if _, err := exec.LookPath("codesign"); err == nil {
			for _, sub := range []string{"Frameworks", "PlugIns"} {
				subDir := filepath.Join(appDir, sub)
				entries, err := os.ReadDir(subDir)
				if err != nil {
					continue
				}
				for _, e := range entries {
					if err := runCodesign(ctx, "-", "", filepath.Join(subDir, e.Name())); err != nil {
						return fmt.Errorf("ad-hoc codesign nested %s: %w", e.Name(), err)
					}
				}
			}
			return runCodesign(ctx, "-", entPath, appDir)
		}
	}

	if ldidBin, err := exec.LookPath("ldid"); err == nil {
		arg := "-S"
		if entPath != "" {
			arg = "-S" + entPath
		}
		cmd := exec.CommandContext(ctx, ldidBin, arg, appDir)
		var out bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &out
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("ldid pseudo-sign failed: %w: %s", err, strings.TrimSpace(out.String()))
		}
		return nil
	}
	return fmt.Errorf("neither codesign (macOS) nor ldid found for TrollStore ad-hoc signing")
}

func runCodesign(ctx context.Context, identity, entPath, target string) error {
	args := []string{"--force", "--sign", identity, "--timestamp=none"}
	if entPath != "" {
		args = append(args, "--entitlements", entPath)
	}
	args = append(args, target)
	cmd := exec.CommandContext(ctx, "codesign", args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("codesign %s: %w: %s", filepath.Base(target), err, strings.TrimSpace(out.String()))
	}
	return nil
}

func dumpEntitlements(ctx context.Context, appDir, outPath string) (string, error) {
	cmd := exec.CommandContext(ctx, "codesign", "-d", "--entitlements", ":-", appDir)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", err
	}
	raw := bytes.TrimSpace(stdout.Bytes())
	if len(raw) == 0 || !bytes.Contains(raw, []byte("<plist")) {
		return "", nil
	}
	if err := os.WriteFile(outPath, raw, 0o600); err != nil {
		return "", err
	}
	return outPath, nil
}

func extractOrCopyAppBundle(inputPath, payloadDir string) (string, error) {
	if err := os.MkdirAll(payloadDir, 0o750); err != nil {
		return "", err
	}
	lower := strings.ToLower(inputPath)
	switch {
	case strings.HasSuffix(lower, ".xcarchive"):
		appsDir := filepath.Join(inputPath, "Products", "Applications")
		matches, err := filepath.Glob(filepath.Join(appsDir, "*.app"))
		if err != nil || len(matches) == 0 {
			return "", fmt.Errorf("no .app found in %s", appsDir)
		}
		dst := filepath.Join(payloadDir, filepath.Base(matches[0]))
		if err := copyDirPreserve(matches[0], dst); err != nil {
			return "", err
		}
		return dst, nil

	case strings.HasSuffix(lower, ".app"):
		dst := filepath.Join(payloadDir, filepath.Base(inputPath))
		if err := copyDirPreserve(inputPath, dst); err != nil {
			return "", err
		}
		return dst, nil

	case strings.HasSuffix(lower, ".ipa") || strings.HasSuffix(lower, ".tipa"):
		if err := unzipArchivePreserve(inputPath, filepath.Dir(payloadDir)); err != nil {
			return "", err
		}
		matches, err := filepath.Glob(filepath.Join(payloadDir, "*.app"))
		if err != nil || len(matches) == 0 {
			return "", fmt.Errorf("no Payload/*.app found inside %s", inputPath)
		}
		return matches[0], nil

	default:
		return "", fmt.Errorf("unsupported iOS bundle %q", inputPath)
	}
}

func copyDirPreserve(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 {
			link, err := os.Readlink(p)
			if err != nil {
				return err
			}
			return os.Symlink(link, target)
		}
		if d.IsDir() {
			return os.MkdirAll(target, info.Mode().Perm())
		}
		in, err := os.Open(p)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, info.Mode().Perm())
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
			_ = out.Close()
			return err
		}
		return out.Close()
	})
}

func unzipArchivePreserve(zipPath, destDir string) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer zr.Close()

	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return err
	}
	for _, f := range zr.File {
		target := filepath.Join(absDest, filepath.FromSlash(f.Name))
		rel, err := filepath.Rel(absDest, target)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("unsafe path in ipa: %q", f.Name)
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		if f.Mode()&os.ModeSymlink != 0 {
			rc, err := f.Open()
			if err != nil {
				return err
			}
			linkBytes, err := io.ReadAll(rc)
			_ = rc.Close()
			if err != nil {
				return err
			}
			_ = os.Remove(target)
			if err := os.Symlink(string(linkBytes), target); err != nil {
				return err
			}
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		mode := f.Mode().Perm()
		if mode == 0 {
			mode = 0o644
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
		if err != nil {
			_ = rc.Close()
			return err
		}
		_, copyErr := io.Copy(out, rc)
		closeErr := out.Close()
		_ = rc.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}

func zipPayloadDir(payloadDir, outZip string) error {
	parent := filepath.Dir(payloadDir)
	f, err := os.Create(outZip)
	if err != nil {
		return err
	}
	zw := zip.NewWriter(f)

	walkErr := filepath.WalkDir(payloadDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(parent, p)
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if d.IsDir() {
			hdr, err := zip.FileInfoHeader(info)
			if err != nil {
				return err
			}
			hdr.Name = filepath.ToSlash(rel) + "/"
			_, err = zw.CreateHeader(hdr)
			return err
		}
		hdr, err := zip.FileInfoHeader(info)
		if err != nil {
			return err
		}
		hdr.Name = filepath.ToSlash(rel)
		hdr.Method = zip.Deflate
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 {
			link, err := os.Readlink(p)
			if err != nil {
				return err
			}
			_, err = w.Write([]byte(link))
			return err
		}
		src, err := os.Open(p)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(w, src)
		_ = src.Close()
		return copyErr
	})
	closeZipErr := zw.Close()
	closeFileErr := f.Close()
	if walkErr != nil {
		return walkErr
	}
	if closeZipErr != nil {
		return closeZipErr
	}
	return closeFileErr
}
