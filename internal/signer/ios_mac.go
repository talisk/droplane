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
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"howett.net/plist"

	"github.com/talisk/droplane/internal/artifact"
)

var (
	// Resource caps for local IPA/app unpacking and copying (overridable in tests).
	maxIPAArchiveFiles       = 50_000
	maxIPAArchiveBytes int64 = 2 << 30 // 2 GiB
)

// IOSOptions configures local macOS signing, packaging, and TestFlight upload.
type IOSOptions struct {
	TeamID           string
	SigningIdentity  string // e.g. "Apple Distribution: Name (TEAMID)" or SHA-1 hash
	ProvisionProfile string // path to .mobileprovision for manual Ad-Hoc signing
	EntitlementsPath string // optional custom entitlements.plist for TrollStore
	ASCKeyID         string // App Store Connect API Key ID
	ASCIssuerID      string // App Store Connect API Issuer UUID
	ASCKeyPath       string // path to AuthKey_<KeyID>.p8
	ForceResign      bool
	DryRun           bool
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

	// Fast path: already an Ad-Hoc/Enterprise signed IPA (must include both profile and _CodeSignature)
	// and caller didn't force re-sign.
	if strings.HasSuffix(lower, ".ipa") && !opts.ForceResign {
		info, err := artifact.ParseIPA(inputPath)
		if err != nil {
			return nil, fmt.Errorf("inspect ipa: %w", err)
		}
		if (info.SignType == "ad-hoc" || info.SignType == "enterprise") && info.HasCodeSignature {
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
			if (info.SignType == "ad-hoc" || info.SignType == "enterprise") && !info.HasCodeSignature {
				return nil, fmt.Errorf("ipa %q has an embedded provisioning profile (%s) but is missing _CodeSignature/CodeResources; re-sign locally with --sign-identity and --profile or pass --resign-remote", inputPath, info.SignType)
			}
			return nil, fmt.Errorf("ipa %q has sign_type=%q (not ad-hoc/enterprise); pass --sign-identity and --profile to re-sign locally, or --resign-remote to sign on server", inputPath, info.SignType)
		}
	}

	if runtime.GOOS != "darwin" {
		return nil, fmt.Errorf("local iOS Ad-Hoc signing requires macOS. Server-side signing with --resign-remote requires an exported .ipa file")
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

	// Strip embedded.mobileprovision safely inside workDir without following symlinks.
	if err := removeFileWithinRoot(workDir, filepath.Join(appDir, "embedded.mobileprovision")); err != nil {
		return nil, fmt.Errorf("strip embedded.mobileprovision: %w", err)
	}

	// Determine entitlements to preserve during pseudo-signing; stage any external entitlements
	// file as a verified regular file inside private workDir before passing to signing tools.
	entPath := ""
	if opts.EntitlementsPath != "" {
		rawEnt, err := readRegularFileBounded(opts.EntitlementsPath, 1<<20)
		if err != nil {
			return nil, fmt.Errorf("read entitlements file: %w", err)
		}
		entPath = filepath.Join(workDir, "entitlements.plist")
		if err := writeFileWithinRoot(workDir, entPath, rawEnt, 0o600); err != nil {
			return nil, fmt.Errorf("stage entitlements file: %w", err)
		}
	} else if runtime.GOOS == "darwin" {
		if extracted, err := dumpEntitlements(ctx, workDir, appDir, filepath.Join(workDir, "entitlements.plist")); err == nil && extracted != "" {
			entPath = extracted
		}
	}

	if err := pseudoSignAppForTrollStore(ctx, workDir, appDir, entPath); err != nil {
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

func validateXCArchiveDir(archivePath string) error {
	li, err := os.Lstat(archivePath)
	if err != nil {
		return err
	}
	if li.Mode()&os.ModeSymlink != 0 || !li.IsDir() {
		return fmt.Errorf("xcarchive %q must be a non-symlink directory", filepath.Base(archivePath))
	}
	archRoot, err := os.OpenRoot(archivePath)
	if err != nil {
		return err
	}
	defer archRoot.Close()
	for _, seg := range []string{"Products", "Products/Applications"} {
		st, stErr := archRoot.Lstat(seg)
		if stErr != nil || st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
			return fmt.Errorf("xcarchive missing safe directory %s", seg)
		}
	}
	appsDir, err := archRoot.Open("Products/Applications")
	if err != nil {
		return fmt.Errorf("open xcarchive Products/Applications: %w", err)
	}
	entries, readErr := appsDir.ReadDir(-1)
	_ = appsDir.Close()
	if readErr != nil {
		return fmt.Errorf("list xcarchive Products/Applications: %w", readErr)
	}
	var appBundleName string
	for _, e := range entries {
		rel := "Products/Applications/" + e.Name()
		st, stErr := archRoot.Lstat(rel)
		if stErr != nil {
			return fmt.Errorf("inspect xcarchive entry %q: %w", rel, stErr)
		}
		if st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("xcarchive contains disallowed symlink %q", rel)
		}
		if strings.HasSuffix(e.Name(), ".app") {
			if !st.IsDir() {
				return fmt.Errorf("xcarchive .app entry %q is not a directory", rel)
			}
			if appBundleName != "" {
				return fmt.Errorf("xcarchive contains multiple .app bundles under Products/Applications")
			}
			appBundleName = e.Name()
		}
	}
	if appBundleName == "" {
		return fmt.Errorf("xcarchive contains no .app bundle under Products/Applications")
	}

	appRoot, err := archRoot.OpenRoot("Products/Applications/" + appBundleName)
	if err != nil {
		return fmt.Errorf("open xcarchive app bundle %q: %w", appBundleName, err)
	}
	defer appRoot.Close()

	infoStat, err := appRoot.Lstat("Info.plist")
	if err != nil || infoStat.Mode()&os.ModeSymlink != 0 || !infoStat.Mode().IsRegular() {
		return fmt.Errorf("xcarchive app bundle %q missing regular Info.plist", appBundleName)
	}

	var (
		fileCount  int
		totalBytes int64
	)
	if err := fs.WalkDir(appRoot.FS(), ".", func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if p == "." {
			return nil
		}
		st, stErr := appRoot.Lstat(p)
		if stErr != nil {
			return stErr
		}
		if st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("xcarchive app bundle contains disallowed symlink %q", p)
		}
		if !st.IsDir() && !st.Mode().IsRegular() {
			return fmt.Errorf("xcarchive app bundle contains disallowed special file %q", p)
		}
		fileCount++
		if fileCount > maxIPAArchiveFiles {
			return fmt.Errorf("xcarchive app bundle exceeds max entry limit (%d)", maxIPAArchiveFiles)
		}
		if st.Mode().IsRegular() {
			totalBytes += st.Size()
			if totalBytes > maxIPAArchiveBytes {
				return fmt.Errorf("xcarchive app bundle exceeds max size (%d bytes)", maxIPAArchiveBytes)
			}
		}
		return nil
	}); err != nil {
		return err
	}
	return nil
}

func exportArchive(ctx context.Context, archivePath, workDir, method string, opts IOSOptions) (string, error) {
	if err := validateXCArchiveDir(archivePath); err != nil {
		return "", err
	}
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
		raw, err := readRegularFileBounded(opts.ProvisionProfile, 4<<20)
		if err != nil {
			return "", fmt.Errorf("read provisioning profile: %w", err)
		}
		prov, err := artifact.ParseMobileProvision(raw)
		if err != nil {
			return "", fmt.Errorf("parse provisioning profile: %w", err)
		}
		appID, ok := prov.Entitlements["application-identifier"].(string)
		if !ok {
			return "", fmt.Errorf("provisioning profile missing application-identifier entitlement")
		}
		dot := strings.IndexByte(appID, '.')
		if dot <= 0 || dot+1 >= len(appID) {
			return "", fmt.Errorf("invalid application-identifier in provisioning profile")
		}
		bundleID := appID[dot+1:]
		exportOpts["provisioningProfiles"] = map[string]string{
			bundleID: prov.Name,
		}
	} else {
		exportOpts["signingStyle"] = "automatic"
	}

	plistBytes, err := plist.MarshalIndent(exportOpts, plist.XMLFormat, "  ")
	if err != nil {
		return "", err
	}
	optsPath := filepath.Join(workDir, "ExportOptions-"+method+".plist")
	if err := writeFileWithinRoot(workDir, optsPath, plistBytes, 0o600); err != nil {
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
		if _, err := readRegularFileBounded(opts.ASCKeyPath, 1<<20); err != nil {
			return "", fmt.Errorf("validate ASC key file: %w", err)
		}
		args = append(args,
			"-authenticationKeyPath", opts.ASCKeyPath,
			"-authenticationKeyID", opts.ASCKeyID,
			"-authenticationKeyIssuerID", opts.ASCIssuerID,
		)
	}

	runCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(runCtx, "xcodebuild", args...)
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
	if err := verifyPathContained(workDir, matches[0]); err != nil {
		return "", fmt.Errorf("exported ipa escaped work directory: %w", err)
	}
	return matches[0], nil
}

func codesignAdHocApp(ctx context.Context, appDir, workDir string, opts IOSOptions) error {
	if opts.SigningIdentity == "" || opts.ProvisionProfile == "" {
		return fmt.Errorf("manual Ad-Hoc re-signing requires both --sign-identity and --profile (.mobileprovision)")
	}
	provRaw, err := readRegularFileBounded(opts.ProvisionProfile, 4<<20)
	if err != nil {
		return fmt.Errorf("read provisioning profile: %w", err)
	}
	prov, err := artifact.ParseMobileProvision(provRaw)
	if err != nil {
		return fmt.Errorf("parse provisioning profile: %w", err)
	}
	if err := writeFileWithinRoot(workDir, filepath.Join(appDir, "embedded.mobileprovision"), provRaw, 0o644); err != nil {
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

	if err := verifyPathContained(workDir, appDir); err != nil {
		return fmt.Errorf("unsafe app bundle path: %w", err)
	}

	// Sign nested frameworks / dylibs first.
	for _, sub := range []string{"Frameworks", "PlugIns"} {
		subDir := filepath.Join(appDir, sub)
		entries, err := os.ReadDir(subDir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.Type()&os.ModeSymlink != 0 {
				return fmt.Errorf("refusing to sign symlinked component %s/%s", sub, e.Name())
			}
			target := filepath.Join(subDir, e.Name())
			if err := verifyPathContained(workDir, target); err != nil {
				return fmt.Errorf("unsafe nested path %s/%s: %w", sub, e.Name(), err)
			}
			if err := runCodesign(ctx, opts.SigningIdentity, "", target); err != nil {
				return fmt.Errorf("codesign nested %s: %w", e.Name(), err)
			}
		}
	}
	return runCodesign(ctx, opts.SigningIdentity, entPath, appDir)
}

func pseudoSignAppForTrollStore(ctx context.Context, workDir, appDir, entPath string) error {
	if err := verifyPathContained(workDir, appDir); err != nil {
		return fmt.Errorf("unsafe app bundle path: %w", err)
	}
	if entPath != "" {
		if err := verifyPathContained(workDir, entPath); err != nil {
			return fmt.Errorf("unsafe entitlements path: %w", err)
		}
	}
	signCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()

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
					if e.Type()&os.ModeSymlink != 0 {
						return fmt.Errorf("refusing to sign symlinked component %s/%s", sub, e.Name())
					}
					target := filepath.Join(subDir, e.Name())
					if err := verifyPathContained(workDir, target); err != nil {
						return fmt.Errorf("unsafe nested path %s/%s: %w", sub, e.Name(), err)
					}
					if err := runCodesign(signCtx, "-", "", target); err != nil {
						return fmt.Errorf("ad-hoc codesign nested %s: %w", e.Name(), err)
					}
				}
			}
			return runCodesign(signCtx, "-", entPath, appDir)
		}
	}

	if ldidBin, err := exec.LookPath("ldid"); err == nil {
		arg := "-S"
		if entPath != "" {
			arg = "-S" + entPath
		}
		cmd := exec.CommandContext(signCtx, ldidBin, arg, appDir)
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
	runCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	args := []string{"--force", "--sign", identity, "--timestamp=none"}
	if entPath != "" {
		args = append(args, "--entitlements", entPath)
	}
	args = append(args, target)
	cmd := exec.CommandContext(runCtx, "codesign", args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("codesign %s: %w: %s", filepath.Base(target), err, strings.TrimSpace(out.String()))
	}
	return nil
}

func dumpEntitlements(ctx context.Context, workDir, appDir, outPath string) (string, error) {
	if err := verifyPathContained(workDir, appDir); err != nil {
		return "", err
	}
	if err := verifyPathContained(workDir, outPath); err != nil {
		return "", err
	}
	runCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, "codesign", "-d", "--entitlements", ":-", appDir)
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
	if err := writeFileWithinRoot(workDir, outPath, raw, 0o600); err != nil {
		return "", err
	}
	return outPath, nil
}

func readRegularFileBounded(pathStr string, maxBytes int64) ([]byte, error) {
	li, err := os.Lstat(pathStr)
	if err != nil {
		return nil, err
	}
	if li.Mode()&os.ModeSymlink != 0 || !li.Mode().IsRegular() {
		return nil, fmt.Errorf("path %q must be a regular non-symlink file", filepath.Base(pathStr))
	}
	f, err := os.Open(pathStr)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("opened file %q is not a regular file", filepath.Base(pathStr))
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file %q exceeds size limit (%d bytes)", filepath.Base(pathStr), maxBytes)
	}
	return data, nil
}

func extractOrCopyAppBundle(inputPath, payloadDir string) (string, error) {
	if err := os.MkdirAll(payloadDir, 0o750); err != nil {
		return "", err
	}
	lower := strings.ToLower(inputPath)
	switch {
	case strings.HasSuffix(lower, ".xcarchive"):
		li, err := os.Lstat(inputPath)
		if err != nil {
			return "", err
		}
		if li.Mode()&os.ModeSymlink != 0 || !li.IsDir() {
			return "", fmt.Errorf("xcarchive %q must be a non-symlink directory", filepath.Base(inputPath))
		}
		archRoot, err := os.OpenRoot(inputPath)
		if err != nil {
			return "", err
		}
		defer archRoot.Close()

		// Verify ancestor components inside .xcarchive are real non-symlink directories.
		for _, seg := range []string{"Products", "Products/Applications"} {
			st, stErr := archRoot.Lstat(seg)
			if stErr != nil || st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
				return "", fmt.Errorf("xcarchive missing safe directory %s", seg)
			}
		}
		appsDirFile, err := archRoot.Open("Products/Applications")
		if err != nil {
			return "", err
		}
		entries, err := appsDirFile.ReadDir(-1)
		_ = appsDirFile.Close()
		if err != nil {
			return "", err
		}
		var appNames []string
		for _, e := range entries {
			if !strings.HasSuffix(e.Name(), ".app") {
				continue
			}
			if e.Type()&os.ModeSymlink != 0 {
				return "", fmt.Errorf("disallowed symlinked app bundle %q inside xcarchive", e.Name())
			}
			if !e.IsDir() {
				continue
			}
			appNames = append(appNames, e.Name())
		}
		if len(appNames) == 0 {
			return "", fmt.Errorf("no .app found in xcarchive Products/Applications")
		}
		if len(appNames) > 1 {
			return "", fmt.Errorf("ambiguous xcarchive contains multiple .app bundles")
		}
		appRel := "Products/Applications/" + appNames[0]
		dst := filepath.Join(payloadDir, appNames[0])
		if err := copySubtreeFromRoot(archRoot, appRel, dst); err != nil {
			return "", err
		}
		return dst, nil

	case strings.HasSuffix(lower, ".app"):
		li, err := os.Lstat(inputPath)
		if err != nil {
			return "", err
		}
		if li.Mode()&os.ModeSymlink != 0 || !li.IsDir() {
			return "", fmt.Errorf("app bundle %q must be a non-symlink directory", filepath.Base(inputPath))
		}
		dst := filepath.Join(payloadDir, filepath.Base(inputPath))
		if err := copyDirPreserve(inputPath, dst); err != nil {
			return "", err
		}
		return dst, nil

	case strings.HasSuffix(lower, ".ipa") || strings.HasSuffix(lower, ".tipa"):
		if err := unzipArchivePreserve(inputPath, filepath.Dir(payloadDir)); err != nil {
			return "", err
		}
		entries, err := os.ReadDir(payloadDir)
		if err != nil {
			return "", fmt.Errorf("read extracted Payload dir: %w", err)
		}
		var found []string
		for _, e := range entries {
			if !strings.HasSuffix(e.Name(), ".app") {
				continue
			}
			if e.Type()&os.ModeSymlink != 0 {
				return "", fmt.Errorf("disallowed symlinked .app in Payload: %q", e.Name())
			}
			if e.IsDir() {
				found = append(found, filepath.Join(payloadDir, e.Name()))
			}
		}
		if len(found) == 0 {
			return "", fmt.Errorf("no Payload/*.app found inside %s", inputPath)
		}
		if len(found) > 1 {
			return "", fmt.Errorf("ambiguous ipa contains multiple Payload/*.app bundles")
		}
		return found[0], nil

	default:
		return "", fmt.Errorf("unsupported iOS bundle %q", inputPath)
	}
}

func copyDirPreserve(src, dst string) error {
	srcRoot, err := os.OpenRoot(src)
	if err != nil {
		return err
	}
	defer srcRoot.Close()
	return copySubtreeFromRoot(srcRoot, ".", dst)
}

func copySubtreeFromRoot(srcRoot *os.Root, srcSubdir, dst string) error {
	if err := os.MkdirAll(dst, 0o750); err != nil {
		return err
	}
	dstRoot, err := os.OpenRoot(dst)
	if err != nil {
		return err
	}
	defer dstRoot.Close()

	var (
		fileCount  int
		totalBytes int64
	)

	var walk func(relDir string) error
	walk = func(relDir string) error {
		srcPath := srcSubdir
		if relDir != "" {
			if srcSubdir == "." {
				srcPath = relDir
			} else {
				srcPath = srcSubdir + "/" + relDir
			}
		}
		dirFile, err := srcRoot.Open(srcPath)
		if err != nil {
			return err
		}
		entries, readErr := dirFile.ReadDir(-1)
		_ = dirFile.Close()
		if readErr != nil {
			return readErr
		}
		for _, e := range entries {
			name := e.Name()
			if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
				return fmt.Errorf("unsafe entry name %q in app bundle", name)
			}
			childRel := name
			if relDir != "" {
				childRel = relDir + "/" + name
			}
			childSrc := childRel
			if srcSubdir != "." {
				childSrc = srcSubdir + "/" + childRel
			}

			linfo, err := srcRoot.Lstat(childSrc)
			if err != nil {
				return err
			}
			mode := linfo.Mode()
			if mode&os.ModeSymlink != 0 {
				return fmt.Errorf("disallowed symlink in app bundle: %q", childRel)
			}
			if !mode.IsDir() && !mode.IsRegular() {
				return fmt.Errorf("disallowed special file in app bundle: %q", childRel)
			}
			if mode.IsDir() {
				perm := mode.Perm()
				if perm == 0 {
					perm = 0o750
				}
				if err := mkdirAllRoot(dstRoot, childRel, perm); err != nil {
					return err
				}
				if err := walk(childRel); err != nil {
					return err
				}
				continue
			}

			fileCount++
			if fileCount > maxIPAArchiveFiles {
				return fmt.Errorf("app bundle exceeds max file limit (%d)", maxIPAArchiveFiles)
			}
			if dir := path.Dir(childRel); dir != "." && dir != "" {
				if err := mkdirAllRoot(dstRoot, dir, 0o750); err != nil {
					return err
				}
			}
			remaining := maxIPAArchiveBytes - totalBytes
			if remaining < 0 {
				return fmt.Errorf("app bundle exceeds max size limit (%d bytes)", maxIPAArchiveBytes)
			}

			in, err := srcRoot.Open(childSrc)
			if err != nil {
				return err
			}
			inStat, statErr := in.Stat()
			if statErr != nil || !inStat.Mode().IsRegular() {
				_ = in.Close()
				return fmt.Errorf("disallowed non-regular file in app bundle: %q", childRel)
			}

			perm := inStat.Mode().Perm()
			if perm == 0 {
				perm = 0o640
			}
			out, err := dstRoot.OpenFile(childRel, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
			if err != nil {
				_ = in.Close()
				return err
			}
			n, copyErr := io.Copy(out, io.LimitReader(in, remaining+1))
			closeOutErr := out.Close()
			_ = in.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeOutErr != nil {
				return closeOutErr
			}
			totalBytes += n
			if totalBytes > maxIPAArchiveBytes {
				return fmt.Errorf("app bundle exceeds max size limit (%d bytes)", maxIPAArchiveBytes)
			}
		}
		return nil
	}

	return walk("")
}

func unzipArchivePreserve(zipPath, destDir string) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer zr.Close()

	if len(zr.File) > maxIPAArchiveFiles {
		return fmt.Errorf("ipa archive exceeds max entry limit (%d > %d)", len(zr.File), maxIPAArchiveFiles)
	}

	if err := os.MkdirAll(destDir, 0o750); err != nil {
		return err
	}
	root, err := os.OpenRoot(destDir)
	if err != nil {
		return err
	}
	defer root.Close()

	var (
		fileCount  int
		totalBytes int64
	)
	for _, f := range zr.File {
		raw := strings.ReplaceAll(f.Name, "\\", "/")
		if strings.ContainsRune(raw, 0) || strings.HasPrefix(raw, "/") || (len(raw) >= 2 && raw[1] == ':') {
			return fmt.Errorf("unsafe path in ipa: %q", f.Name)
		}
		cleanRel := path.Clean(raw)
		if cleanRel == "." || cleanRel == "" {
			continue
		}
		if cleanRel == ".." || strings.HasPrefix(cleanRel, "../") || strings.Contains("/"+cleanRel+"/", "/../") {
			return fmt.Errorf("unsafe path in ipa: %q", f.Name)
		}

		mode := f.Mode()
		if mode&os.ModeSymlink != 0 {
			return fmt.Errorf("disallowed symlink in ipa: %q", f.Name)
		}
		if f.FileInfo().IsDir() {
			if err := mkdirAllRoot(root, cleanRel, 0o750); err != nil {
				return err
			}
			continue
		}
		if mode.Type() != 0 {
			return fmt.Errorf("disallowed special file in ipa: %q", f.Name)
		}

		fileCount++
		if fileCount > maxIPAArchiveFiles {
			return fmt.Errorf("ipa archive exceeds max file limit (%d)", maxIPAArchiveFiles)
		}
		if dir := path.Dir(cleanRel); dir != "." && dir != "" {
			if err := mkdirAllRoot(root, dir, 0o750); err != nil {
				return err
			}
		}

		remaining := maxIPAArchiveBytes - totalBytes
		if remaining < 0 {
			return fmt.Errorf("ipa archive exceeds max uncompressed size (%d bytes)", maxIPAArchiveBytes)
		}

		rc, err := f.Open()
		if err != nil {
			return err
		}
		perm := mode.Perm()
		if perm == 0 {
			perm = 0o644
		}
		out, err := root.OpenFile(cleanRel, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
		if err != nil {
			_ = rc.Close()
			return err
		}
		n, copyErr := io.Copy(out, io.LimitReader(rc, remaining+1))
		closeErr := out.Close()
		_ = rc.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
		totalBytes += n
		if totalBytes > maxIPAArchiveBytes {
			return fmt.Errorf("ipa archive exceeds max uncompressed size (%d bytes)", maxIPAArchiveBytes)
		}
	}
	return nil
}

func mkdirAllRoot(root *os.Root, relSlash string, perm os.FileMode) error {
	clean := path.Clean(relSlash)
	if clean == "." || clean == "" {
		return nil
	}
	parts := strings.Split(clean, "/")
	cur := ""
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return fmt.Errorf("unsafe directory path %q", relSlash)
		}
		if cur == "" {
			cur = part
		} else {
			cur = cur + "/" + part
		}
		if err := root.Mkdir(cur, perm); err != nil {
			if fi, statErr := root.Lstat(cur); statErr == nil && fi.IsDir() {
				continue
			}
			return err
		}
	}
	return nil
}

func removeFileWithinRoot(workDir, targetPath string) error {
	rel, err := filepath.Rel(workDir, targetPath)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("path escapes workspace")
	}
	root, err := os.OpenRoot(workDir)
	if err != nil {
		return err
	}
	defer root.Close()
	relSlash := filepath.ToSlash(rel)
	fi, err := root.Lstat(relSlash)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to operate on symlink %q", relSlash)
	}
	return root.Remove(relSlash)
}

func writeFileWithinRoot(workDir, targetPath string, data []byte, perm os.FileMode) error {
	rel, err := filepath.Rel(workDir, targetPath)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("path escapes workspace")
	}
	root, err := os.OpenRoot(workDir)
	if err != nil {
		return err
	}
	defer root.Close()
	relSlash := filepath.ToSlash(rel)
	if fi, err := root.Lstat(relSlash); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to overwrite symlink %q", relSlash)
	}
	f, err := root.OpenFile(relSlash, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(data)
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}

func verifyPathContained(workDir, targetPath string) error {
	realWork, err := filepath.EvalSymlinks(workDir)
	if err != nil {
		return err
	}
	realTarget, err := filepath.EvalSymlinks(targetPath)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(realWork, realTarget)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("resolved path escapes workspace")
	}
	return nil
}

func zipPayloadDir(payloadDir, outZip string) error {
	parent := filepath.Dir(payloadDir)
	f, err := os.OpenFile(outZip, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	zw := zip.NewWriter(f)

	walkErr := filepath.WalkDir(payloadDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("disallowed symlink while zipping payload: %q", p)
		}
		if !d.IsDir() && !d.Type().IsRegular() {
			return fmt.Errorf("disallowed special file while zipping payload: %q", p)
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
