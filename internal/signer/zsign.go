package signer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/talisk/droplane/internal/artifact"
)

// ErrZSignOutputLimitExceeded indicates zsign exceeded the pre-reserved disk output limit.
var ErrZSignOutputLimitExceeded = errors.New("zsign output exceeded storage quota limit")

// ZSignConfig configures optional Linux/cross-platform IPA re-signing using zhlynn/zsign (MIT).
type ZSignConfig struct {
	BinaryPath         string              // path to zsign binary (default "zsign")
	P12Path            string              // path to .p12 certificate or PEM private key
	CertPath           string              // optional path to PEM certificate (when P12Path is a PEM private key)
	P12Password        string              // password for .p12 (never passed on CLI argv)
	ProvisionPath      string              // path to .mobileprovision
	BundleIDOverride   string              // optional new bundle identifier
	DisplayName        string              // optional new display name
	AllowedApps        []string            // optional allowlist of app slugs authorized for server-side resigning
	AllowedBundleIDs   []string            // optional allowlist of bundle IDs (exact or trailing ".*")
	AllowedTeamIDs     []string            // optional allowlist of Apple Team IDs authorized in the server profile
	AllowedAppBundles  map[string][]string // optional per-app bundle ID bindings (appSlug -> allowed bundle patterns)
	MaxOutputBytes     int64               // optional hard OS-level RLIMIT_FSIZE per-file limit for zsign output
	MaxTotalWorkBytes  int64               // optional combined output + workDir live budget (defaults to MaxOutputBytes if unset)
	MaxVerifyWorkBytes int64               // optional post-resign verification scratch workspace limit
	TempBaseDir        string
	WorkDir            string
}

// Enabled reports whether server-side zsign re-signing has all required inputs configured.
func (c ZSignConfig) Enabled() bool {
	return c.P12Path != "" && c.ProvisionPath != ""
}

// AllowsApp reports whether appSlug is permitted under AllowedApps (empty allows any).
func (c ZSignConfig) AllowsApp(appSlug string) bool {
	if len(c.AllowedApps) == 0 {
		return true
	}
	for _, a := range c.AllowedApps {
		if strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(appSlug)) {
			return true
		}
	}
	return false
}

// AllowsBundleID reports whether bundleID is permitted under AllowedBundleIDs (empty allows any).
func (c ZSignConfig) AllowsBundleID(bundleID string) bool {
	if len(c.AllowedBundleIDs) == 0 {
		return true
	}
	return matchesBundlePatternList(bundleID, c.AllowedBundleIDs)
}

// AllowsAppBundle verifies that (appSlug, bundleID) is allowed under AllowedApps, AllowedBundleIDs,
// and any explicit per-app bundle binding in AllowedAppBundles.
func (c ZSignConfig) AllowsAppBundle(appSlug, bundleID string) bool {
	if !c.AllowsApp(appSlug) || !c.AllowsBundleID(bundleID) {
		return false
	}
	if len(c.AllowedAppBundles) == 0 {
		return true
	}
	patterns, ok := c.AllowedAppBundles[strings.ToLower(strings.TrimSpace(appSlug))]
	if !ok || len(patterns) == 0 {
		return false
	}
	return matchesBundlePatternList(bundleID, patterns)
}

// SigningProfile binds the policy check and expected output digest to one
// read of the operator-supplied provisioning profile.
type SigningProfile struct {
	SHA256                string
	ExpiresAt             time.Time
	bundlePattern         string
	appIDPrefix           string
	teamIdentifiers       []string
	teamEntitlement       string
	developerCertificates [][]byte
}

func (p *SigningProfile) AllowsBundleID(bundleID string) bool {
	return matchesBundlePattern(bundleID, p.bundlePattern)
}

// CheckSigningMaterial checks the current files without invoking a signing tool
// or decrypting the private key. Repeat this for each job to cover rotations.
func (c ZSignConfig) CheckSigningMaterial(now time.Time) (*SigningProfile, error) {
	if err := c.checkSigningFiles(); err != nil {
		return nil, err
	}
	profile, err := readSigningProfile(c.ProvisionPath, c.AllowedTeamIDs)
	if err != nil {
		return nil, err
	}
	if !now.Before(profile.ExpiresAt) {
		return nil, fmt.Errorf("DROPLANE_ZSIGN_PROVISION has expired or lacks ExpirationDate")
	}
	return profile, nil
}

func (c ZSignConfig) checkSigningFiles() error {
	if !c.Enabled() {
		return fmt.Errorf("DROPLANE_ZSIGN_P12 and DROPLANE_ZSIGN_PROVISION must both be configured")
	}
	if c.CertPath != "" && c.P12Password != "" {
		return fmt.Errorf("DROPLANE_ZSIGN_CERT cannot be used with DROPLANE_ZSIGN_P12_PASSWORD")
	}
	for _, file := range []struct {
		name, path string
		private    bool
	}{
		{"DROPLANE_ZSIGN_P12", c.P12Path, true},
		{"DROPLANE_ZSIGN_PROVISION", c.ProvisionPath, false},
		{"DROPLANE_ZSIGN_CERT", c.CertPath, false},
	} {
		if file.path == "" {
			continue
		}
		fi, err := os.Lstat(file.path)
		if err != nil || !fi.Mode().IsRegular() || fi.Size() <= 0 || fi.Size() > maxVerifyMetadataBytes {
			return fmt.Errorf("%s requires a nonempty regular file (no symlink, max 8 MiB)", file.name)
		}
		if runtime.GOOS != "windows" {
			if file.private && fi.Mode().Perm()&0o077 != 0 {
				return fmt.Errorf("%s must be owner-only (use mode 0600 or 0400)", file.name)
			}
			if fi.Mode().Perm()&0o022 != 0 {
				return fmt.Errorf("%s must not be writable by group or others", file.name)
			}
		}
		f, err := os.Open(file.path)
		if err != nil {
			return fmt.Errorf("%s is unreadable", file.name)
		}
		_ = f.Close()
	}
	return nil
}

// ValidateBundleIDAgainstProfile checks the profile's bundle and team scope.
func ValidateBundleIDAgainstProfile(provPath, bundleID string, allowedTeamIDs ...string) error {
	profile, err := readSigningProfile(provPath, allowedTeamIDs)
	if err != nil {
		return err
	}
	if !profile.AllowsBundleID(bundleID) {
		return fmt.Errorf("ipa bundle_id does not match server provisioning profile")
	}
	return nil
}

func readSigningProfile(provPath string, allowedTeamIDs []string) (*SigningProfile, error) {
	raw, err := readRegularFileBounded(provPath, maxVerifyMetadataBytes)
	if err != nil {
		return nil, fmt.Errorf("cannot read DROPLANE_ZSIGN_PROVISION")
	}
	prov, err := artifact.ParseMobileProvision(raw)
	if err != nil {
		return nil, fmt.Errorf("cannot parse DROPLANE_ZSIGN_PROVISION")
	}
	if len(prov.TeamIdentifier) == 0 || strings.TrimSpace(prov.TeamIdentifier[0]) == "" {
		return nil, fmt.Errorf("provisioning profile missing TeamIdentifier")
	}
	appID, _ := prov.Entitlements["application-identifier"].(string)
	appID = strings.TrimSpace(appID)
	if appID == "" {
		return nil, fmt.Errorf("server provisioning profile missing application-identifier entitlement")
	}
	dot := strings.IndexByte(appID, '.')
	if dot <= 0 || dot+1 >= len(appID) {
		return nil, fmt.Errorf("invalid application-identifier in provisioning profile")
	}
	appIDPrefix := appID[:dot]
	pattern := appID[dot+1:]

	// Per Apple QA1879, ApplicationIdentifierPrefix and TeamIdentifier are distinct concepts
	// (legacy App ID Prefixes may differ from the Team ID). Verify each independently:
	// 1. application-identifier's prefix must match ApplicationIdentifierPrefix (or TeamIdentifier if prefix list is omitted).
	prefixCandidates := prov.ApplicationIdentifierPrefix
	if len(prefixCandidates) == 0 {
		prefixCandidates = prov.TeamIdentifier
	}
	if len(prefixCandidates) > 0 {
		matchedPrefix := false
		for _, pfx := range prefixCandidates {
			if strings.TrimSpace(pfx) == appIDPrefix {
				matchedPrefix = true
				break
			}
		}
		if !matchedPrefix {
			return nil, fmt.Errorf("provisioning profile application-identifier prefix mismatches ApplicationIdentifierPrefix")
		}
	}
	// 2. When AllowedTeamIDs is configured, strictly verify against the profile's declared TeamIdentifier
	// (never conflating App ID Prefix with Team ID).
	if len(allowedTeamIDs) > 0 {
		allowedSet := make(map[string]struct{}, len(allowedTeamIDs))
		for _, t := range allowedTeamIDs {
			if s := strings.TrimSpace(t); s != "" {
				allowedSet[s] = struct{}{}
			}
		}
		matchedTeam := false
		for _, pt := range prov.TeamIdentifier {
			if _, ok := allowedSet[strings.TrimSpace(pt)]; ok {
				matchedTeam = true
				break
			}
		}
		if !matchedTeam {
			return nil, fmt.Errorf("provisioning profile TeamIdentifier is not in authorized teams")
		}
	}

	sum := sha256.Sum256(raw)
	teamEntitlement, _ := prov.Entitlements["com.apple.developer.team-identifier"].(string)
	return &SigningProfile{
		SHA256:                hex.EncodeToString(sum[:]),
		ExpiresAt:             prov.ExpirationDate,
		bundlePattern:         pattern,
		appIDPrefix:           appIDPrefix,
		teamIdentifiers:       prov.TeamIdentifier,
		teamEntitlement:       strings.TrimSpace(teamEntitlement),
		developerCertificates: prov.DeveloperCertificates,
	}, nil
}

func matchesBundlePatternList(bundleID string, patterns []string) bool {
	for _, p := range patterns {
		if matchesBundlePattern(bundleID, strings.TrimSpace(p)) {
			return true
		}
	}
	return false
}

func matchesBundlePattern(bundleID, pattern string) bool {
	bundleID = strings.TrimSpace(bundleID)
	pattern = strings.TrimSpace(pattern)
	if bundleID == "" || pattern == "" {
		return false
	}
	if pattern == "*" {
		return true
	}
	if strings.HasSuffix(pattern, ".*") {
		prefix := strings.TrimSuffix(pattern, "*")
		return strings.HasPrefix(bundleID, prefix) && len(bundleID) > len(prefix)
	}
	return bundleID == pattern
}

type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	rem := l.max - l.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			_, _ = l.buf.Write(p[:rem])
		} else {
			_, _ = l.buf.Write(p)
		}
	}
	return len(p), nil
}

// ResignWithZSign invokes the external zsign CLI (MIT) to re-sign an IPA into outputPath.
// Certificate passwords are NEVER placed in command-line arguments or child environment variables.
func ResignWithZSign(ctx context.Context, cfg ZSignConfig, inputIPA, outputIPA string) error {
	if !cfg.Enabled() {
		return fmt.Errorf("zsign is not configured: p12 and mobileprovision paths are required")
	}
	bin := cfg.BinaryPath
	if bin == "" {
		bin = "zsign"
	}
	if _, err := exec.LookPath(bin); err != nil {
		return fmt.Errorf("zsign binary %q not found in PATH", bin)
	}
	if err := cfg.checkSigningFiles(); err != nil {
		return err
	}

	workDir := cfg.WorkDir
	ownWorkDir := false
	if workDir == "" {
		var err error
		workDir, err = os.MkdirTemp(cfg.TempBaseDir, "droplane-zsign-*")
		if err != nil {
			return fmt.Errorf("allocate signing temp dir: %w", err)
		}
		ownWorkDir = true
	}
	_ = os.Chmod(workDir, 0o700)
	defer func() {
		if ownWorkDir {
			if cleanErr := wipeAndRemoveDir(workDir); cleanErr != nil {
				log.Printf("droplane zsign warning: failed to wipe/remove temporary signing dir: %v", cleanErr)
			}
		} else {
			if cleanErr := wipeDirContents(workDir); cleanErr != nil {
				log.Printf("droplane zsign warning: failed to wipe temporary signing dir contents: %v", cleanErr)
			}
		}
	}()

	signCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()

	var args []string
	switch {
	case cfg.CertPath != "":
		args = []string{"-k", cfg.P12Path, "-c", cfg.CertPath}

	case cfg.P12Password != "":
		// Decrypt .p12 using openssl over a private fd pipe (never argv/env) into 0600 temp PEMs
		// so zsign never receives -p <password> on its command line.
		keyPEM := filepath.Join(workDir, "key.pem")
		certPEM := filepath.Join(workDir, "cert.pem")
		if err := decryptP12ToPEM(signCtx, cfg.P12Path, cfg.P12Password, keyPEM, certPEM, workDir); err != nil {
			return err
		}
		args = []string{"-k", keyPEM, "-c", certPEM}

	default:
		args = []string{"-k", cfg.P12Path}
	}

	// Pass -t workDir explicitly so upstream zhlynn/zsign unpacks the IPA inside our tracked,
	// monitored 0700 workspace rather than defaulting to /tmp on Unix.
	args = append(args,
		"-m", cfg.ProvisionPath,
		"-t", workDir,
		"-o", outputIPA,
		"-z", "6",
	)
	if cfg.BundleIDOverride != "" {
		args = append(args, "-b", cfg.BundleIDOverride)
	}
	if cfg.DisplayName != "" {
		args = append(args, "-n", cfg.DisplayName)
	}
	args = append(args, inputIPA)

	cmd, err := buildZSignCommand(signCtx, bin, args, cfg.MaxOutputBytes)
	if err != nil {
		return err
	}
	configureChildProcessGroup(cmd)
	// Terminate the entire process group (-pid) on timeout or caller cancellation as well as quota aborts.
	cmd.Cancel = func() error {
		killChildProcessGroup(cmd)
		return nil
	}
	cmd.WaitDelay = 2 * time.Second
	cmd.Env = sanitizedSubprocessEnv(workDir)
	out := &limitedBuffer{max: 64 << 10}
	cmd.Stdout = out
	cmd.Stderr = out

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("zsign start failed: %w", err)
	}

	totalBudget := cfg.MaxTotalWorkBytes
	if totalBudget <= 0 {
		totalBudget = cfg.MaxOutputBytes
	}

	var limitExceeded atomic.Bool
	stopWatch := make(chan struct{})
	watchDone := make(chan struct{})
	if cfg.MaxOutputBytes > 0 || totalBudget > 0 {
		go func() {
			defer close(watchDone)
			ticker := time.NewTicker(5 * time.Millisecond)
			defer ticker.Stop()
			check := func() bool {
				var outSz int64
				if fi, stErr := os.Stat(outputIPA); stErr == nil && !fi.IsDir() {
					outSz = fi.Size()
				}
				overFile := cfg.MaxOutputBytes > 0 && outSz > cfg.MaxOutputBytes
				overTotal := totalBudget > 0 && (outSz+zsignDirSize(workDir)) > totalBudget
				if overFile || overTotal {
					limitExceeded.Store(true)
					cancel()
					killChildProcessGroup(cmd)
					return true
				}
				return false
			}
			for {
				select {
				case <-stopWatch:
					return
				case <-ticker.C:
					if check() {
						return
					}
				}
			}
		}()
	} else {
		close(watchDone)
	}

	waitErr := cmd.Wait()
	close(stopWatch)
	<-watchDone

	if limitExceeded.Load() {
		_ = os.Remove(outputIPA)
		return ErrZSignOutputLimitExceeded
	}
	if waitErr != nil {
		lowErr := strings.ToLower(waitErr.Error() + " " + out.buf.String())
		if cfg.MaxOutputBytes > 0 {
			if strings.Contains(lowErr, "file size limit") || strings.Contains(lowErr, "file too large") {
				_ = os.Remove(outputIPA)
				return ErrZSignOutputLimitExceeded
			}
			flooredCap := cfg.MaxOutputBytes
			if flooredCap >= 1024 {
				flooredCap = (flooredCap / 1024) * 1024
			}
			if fi, stErr := os.Stat(outputIPA); stErr == nil && fi.Size() >= flooredCap {
				_ = os.Remove(outputIPA)
				return ErrZSignOutputLimitExceeded
			}
		}
		return fmt.Errorf("zsign execution failed: %w", waitErr)
	}
	if cfg.MaxOutputBytes > 0 || totalBudget > 0 {
		var outSz int64
		if fi, stErr := os.Stat(outputIPA); stErr == nil && !fi.IsDir() {
			outSz = fi.Size()
		}
		if (cfg.MaxOutputBytes > 0 && outSz > cfg.MaxOutputBytes) || (totalBudget > 0 && outSz+zsignDirSize(workDir) > totalBudget) {
			_ = os.Remove(outputIPA)
			return ErrZSignOutputLimitExceeded
		}
	}
	return nil
}

func buildZSignCommand(ctx context.Context, bin string, args []string, maxOutputBytes int64) (*exec.Cmd, error) {
	if maxOutputBytes <= 0 {
		return exec.CommandContext(ctx, bin, args...), nil
	}
	if runtime.GOOS == "windows" {
		return nil, fmt.Errorf("cannot enforce OS-level RLIMIT_FSIZE (%d bytes) on Windows", maxOutputBytes)
	}
	// On Linux prefer prlimit (exact byte RLIMIT_FSIZE, no shell wrapper).
	if runtime.GOOS == "linux" {
		if prlimitBin, err := exec.LookPath("prlimit"); err == nil {
			fsize := strconv.FormatInt(maxOutputBytes, 10)
			fullArgs := append([]string{"--fsize=" + fsize + ":" + fsize, "--", bin}, args...)
			return exec.CommandContext(ctx, prlimitBin, fullArgs...), nil
		}
	}
	// Fallback on macOS / Alpine / other Unix: enforce kernel RLIMIT_FSIZE via ulimit -H -S -f
	// floored to 1024-byte blocks so the kernel limit NEVER exceeds maxOutputBytes.
	// Zero string interpolation of paths or user inputs (all passed via positional "$@").
	blocksKiB := maxOutputBytes / 1024
	if blocksKiB < 1 {
		return nil, ErrZSignOutputLimitExceeded
	}
	shellBin := ""
	if bashBin, err := exec.LookPath("bash"); err == nil {
		shellBin = bashBin
	} else if shBin, err := exec.LookPath("/bin/sh"); err == nil {
		shellBin = shBin
	}
	if shellBin == "" {
		return nil, fmt.Errorf("cannot enforce OS-level RLIMIT_FSIZE: neither prlimit nor POSIX shell available")
	}
	script := fmt.Sprintf("ulimit -H -S -f %d && exec \"$@\"", blocksKiB)
	fullArgs := append([]string{"-c", script, "droplane-rlimit", bin}, args...)
	return exec.CommandContext(ctx, shellBin, fullArgs...), nil
}

func zsignDirSize(dir string) int64 {
	var total int64
	_ = filepath.Walk(dir, func(_ string, info os.FileInfo, err error) error {
		if err == nil && info != nil && !info.IsDir() {
			total += info.Size()
		}
		return nil
	})
	return total
}

func wipeDirContents(dir string) error {
	if dir == "" {
		return nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var firstErr error
	for _, e := range entries {
		p := filepath.Join(dir, e.Name())
		if err := wipeAndRemoveDir(p); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func decryptP12ToPEM(ctx context.Context, p12Path, password, keyOut, certOut, workDir string) error {
	opensslBin, err := exec.LookPath("openssl")
	if err != nil {
		return fmt.Errorf("openssl is required to decrypt password-protected .p12 without exposing password in process arguments")
	}

	runExtract := func(extraArgs []string, outPath string) error {
		// Create output file with strict 0600 permissions before openssl writes private key material.
		if f, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600); err != nil {
			return err
		} else {
			_ = f.Close()
		}

		pr, pw, err := os.Pipe()
		if err != nil {
			return err
		}
		defer pr.Close()

		args := append([]string{"pkcs12", "-in", p12Path, "-passin", "fd:3", "-nodes"}, extraArgs...)
		args = append(args, "-out", outPath)
		cmd := exec.CommandContext(ctx, opensslBin, args...)
		cmd.Env = sanitizedSubprocessEnv(workDir)
		cmd.ExtraFiles = []*os.File{pr} // becomes fd 3 in child process
		out := &limitedBuffer{max: 16 << 10}
		cmd.Stdout = out
		cmd.Stderr = out

		if err := cmd.Start(); err != nil {
			_ = pw.Close()
			return err
		}
		_, writeErr := io.WriteString(pw, password+"\n")
		closeErr := pw.Close()
		waitErr := cmd.Wait()
		if writeErr != nil || closeErr != nil || waitErr != nil {
			return fmt.Errorf("openssl pkcs12 extraction failed")
		}
		return nil
	}

	// Try standard OpenSSL first; retry with -legacy for older Apple Developer RC2/3DES .p12 files.
	if err := runExtract([]string{"-nocerts"}, keyOut); err != nil {
		if err2 := runExtract([]string{"-legacy", "-nocerts"}, keyOut); err2 != nil {
			return fmt.Errorf("failed to extract private key from p12 certificate")
		}
		if err2 := runExtract([]string{"-legacy", "-nokeys"}, certOut); err2 != nil {
			return fmt.Errorf("failed to extract certificate from p12 certificate")
		}
		return nil
	}
	if err := runExtract([]string{"-nokeys"}, certOut); err != nil {
		if err2 := runExtract([]string{"-legacy", "-nokeys"}, certOut); err2 != nil {
			return fmt.Errorf("failed to extract certificate from p12 certificate")
		}
	}
	return nil
}

func sanitizedSubprocessEnv(workDir string) []string {
	pathVal := os.Getenv("PATH")
	if pathVal == "" {
		pathVal = "/usr/local/bin:/usr/bin:/bin"
	}
	return []string{
		"PATH=" + pathVal,
		"HOME=" + workDir,
		"TMPDIR=" + workDir,
		"LANG=C",
	}
}

func wipeAndRemoveDir(dir string) error {
	if dir == "" {
		return nil
	}
	var firstErr error
	walkErr := filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			return nil
		}
		if info.IsDir() || !info.Mode().IsRegular() {
			return nil
		}
		f, openErr := os.OpenFile(p, os.O_WRONLY, 0)
		if openErr != nil {
			if firstErr == nil {
				firstErr = openErr
			}
			return nil
		}
		sz := info.Size()
		if sz > 0 && sz <= 1<<20 {
			if _, wErr := f.Write(make([]byte, sz)); wErr != nil && firstErr == nil {
				firstErr = wErr
			}
		}
		if cErr := f.Close(); cErr != nil && firstErr == nil {
			firstErr = cErr
		}
		return nil
	})
	if walkErr != nil && firstErr == nil {
		firstErr = walkErr
	}
	if rmErr := os.RemoveAll(dir); rmErr != nil && firstErr == nil {
		firstErr = rmErr
	}
	return firstErr
}
