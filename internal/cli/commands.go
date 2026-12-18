package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/talisk/droplane/internal/artifact"
	"github.com/talisk/droplane/internal/model"
	"github.com/talisk/droplane/internal/server"
	"github.com/talisk/droplane/internal/signer"
)

// Version metadata overridden at build time via -ldflags.
var (
	Version = "0.1.0-dev"
	Commit  = "local"
)

// Run dispatches the top-level droplane CLI command.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	switch args[0] {
	case "serve":
		return runServe(args[1:], stdout, stderr)
	case "publish":
		return runPublish(args[1:], stdout, stderr)
	case "list", "ls":
		return runList(args[1:], stdout, stderr)
	case "revoke", "rm":
		return runRevoke(args[1:], stdout, stderr)
	case "stats":
		return runStats(args[1:], stdout, stderr)
	case "doctor":
		return runDoctor(args[1:], stdout, stderr)
	case "init":
		return runInit(args[1:], stdout, stderr)
	case "version", "-v", "--version":
		fmt.Fprintf(stdout, "droplane %s (%s, %s/%s)\n", Version, Commit, runtime.GOOS, runtime.GOARCH)
		return 0
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `Droplane — Self-hosted Artifact Acceptance Hub & CLI

Usage:
  droplane serve   [flags]                       Start the Droplane HTTP server
  droplane publish <web|android|ios> [path]      Package, sign (iOS), and publish an artifact
  droplane list    [--app ...] [--kind ...]      List active releases
  droplane revoke  <token>                       Revoke a release and delete stored files
  droplane stats   [--json]                      Show server storage & release metrics
  droplane doctor                                Check local signing toolchain and server health
  droplane init    [--project] [--force]         Create ~/.config/droplane/config.toml or .droplane.yaml
  droplane version                               Print binary version

iOS publish modes (--mode):
  adhoc       Apple Developer Ad-Hoc OTA (itms-services://) — auto-signs .xcarchive/.ipa on macOS
  trollstore  TrollStore permanent install (apple-magnifier:// + .tipa) — strips profile & pseudo-signs
  testflight  Upload via xcrun altool (ASC API Key) & publish unified TestFlight acceptance card
`)
}

func runServe(args []string, stdout, stderr io.Writer) int {
	cfg := server.DefaultConfig()
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&cfg.ListenAddr, "listen", cfg.ListenAddr, "HTTP listen address")
	fs.StringVar(&cfg.BaseURL, "base-url", cfg.BaseURL, "Public base URL (e.g. https://drop.example.com)")
	fs.StringVar(&cfg.PreviewDomain, "preview-domain", cfg.PreviewDomain, "Wildcard preview domain for Web releases (e.g. p.example.com)")
	fs.StringVar(&cfg.DataDir, "data-dir", cfg.DataDir, "Data directory for SQLite and artifacts")
	fs.StringVar(&cfg.AdminToken, "admin-token", cfg.AdminToken, "Admin API/UI token (or DROPLANE_ADMIN_TOKEN)")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	srv, err := server.New(cfg)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	defer srv.Close()
	srv.StartGC()

	httpSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv,
		ReadHeaderTimeout: 15 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
	}()

	fmt.Fprintf(stdout, "Droplane %s listening on %s (base=%s preview_domain=%q)\n",
		Version, cfg.ListenAddr, cfg.BaseURL, cfg.PreviewDomain)
	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		fmt.Fprintf(stderr, "server error: %v\n", err)
		return 1
	}
	return 0
}

func runPublish(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: droplane publish <web|android|ios> [path] [flags]")
		return 2
	}

	platform := strings.ToLower(args[0])
	rest := args[1:]
	// Allow positional path right after platform (`droplane publish web ./dist --app foo`).
	var positionalPath string
	if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		positionalPath = rest[0]
		rest = rest[1:]
	}

	cwd, _ := os.Getwd()
	gcfg, err := LoadGlobalConfig("")
	if err != nil {
		fmt.Fprintf(stderr, "config error: %v\n", err)
		return 1
	}
	pcfg, _, err := LoadProjectConfig(cwd)
	if err != nil {
		fmt.Fprintf(stderr, "project config error: %v\n", err)
		return 1
	}

	fs := flag.NewFlagSet("publish", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		serverURL       = gcfg.Server
		token           = gcfg.Token
		appSlug         = firstNonEmptyStr(pcfg.App, DetectAppSlug(cwd))
		appName         = pcfg.AppName
		version         = ""
		buildNumber     = ""
		bundleID        = ""
		channel         = pcfg.Channel
		notes           = ""
		ttl             = firstNonEmptyStr(pcfg.TTL, gcfg.DefaultTTL)
		iosMode         = firstNonEmptyStr(pcfg.IOS.DefaultMode, "adhoc")
		teamID          = gcfg.IOS.TeamID
		signIdentity    = gcfg.IOS.SigningIdentity
		profilePath     = gcfg.IOS.AdHocProfile
		entitlements    = pcfg.IOS.Entitlements
		ascKeyID        = gcfg.IOS.ASCKeyID
		ascIssuerID     = gcfg.IOS.ASCIssuerID
		ascKeyPath      = gcfg.IOS.ASCKeyPath
		tfURL           = pcfg.IOS.TestFlightURL
		tfStatus        = "UPLOADED"
		spaFallback     = true
		forceResign     = false
		resignRemote    = false
		skipUploadASC   = false
		dryRun          = false
		qrOutPath       = ""
		qrInstallPath   = ""
		noQR            = false
		jsonOut         = false
	)
	if pcfg.Web.SPAFallback != nil {
		spaFallback = *pcfg.Web.SPAFallback
	}

	fs.StringVar(&serverURL, "server", serverURL, "Droplane server base URL")
	fs.StringVar(&token, "token", token, "Droplane upload/admin Bearer token")
	fs.StringVar(&appSlug, "app", appSlug, "App slug")
	fs.StringVar(&appName, "name", appName, "Display name override")
	fs.StringVar(&version, "version", version, "Version string override")
	fs.StringVar(&buildNumber, "build", buildNumber, "Build number override")
	fs.StringVar(&bundleID, "bundle-id", bundleID, "Bundle ID / package override")
	fs.StringVar(&channel, "channel", channel, "Release channel label")
	fs.StringVar(&notes, "notes", notes, "Release notes / changelog")
	fs.StringVar(&ttl, "ttl", ttl, "TTL duration (e.g. 24h, 7d, 30d, never)")
	fs.StringVar(&iosMode, "mode", iosMode, "iOS mode: adhoc, trollstore, or testflight")
	fs.StringVar(&teamID, "team-id", teamID, "Apple Developer Team ID")
	fs.StringVar(&signIdentity, "sign-identity", signIdentity, "macOS codesign identity")
	fs.StringVar(&profilePath, "profile", profilePath, "Path to .mobileprovision for manual Ad-Hoc signing")
	fs.StringVar(&entitlements, "entitlements", entitlements, "Custom entitlements.plist for TrollStore")
	fs.StringVar(&ascKeyID, "asc-key-id", ascKeyID, "App Store Connect API Key ID")
	fs.StringVar(&ascIssuerID, "asc-issuer-id", ascIssuerID, "App Store Connect API Issuer UUID")
	fs.StringVar(&ascKeyPath, "asc-key-path", ascKeyPath, "Path to AuthKey_<KeyID>.p8")
	fs.StringVar(&tfURL, "tf-url", tfURL, "TestFlight invite/public URL (https://testflight.apple.com/join/...)")
	fs.StringVar(&tfStatus, "tf-status", tfStatus, "TestFlight build status badge")
	fs.BoolVar(&spaFallback, "spa", spaFallback, "Enable SPA index.html fallback for Web previews")
	fs.BoolVar(&forceResign, "resign", forceResign, "Force local iOS re-signing / repackaging")
	fs.BoolVar(&resignRemote, "resign-remote", resignRemote, "Request server-side zsign re-signing for iOS Ad-Hoc")
	fs.BoolVar(&skipUploadASC, "skip-asc-upload", skipUploadASC, "Register TestFlight card without running xcrun altool")
	fs.BoolVar(&dryRun, "dry-run", dryRun, "Validate and prepare artifact locally without uploading")
	fs.StringVar(&qrOutPath, "qr-out", qrOutPath, "Save acceptance landing QR code PNG to this file path")
	fs.StringVar(&qrInstallPath, "qr-install-out", qrInstallPath, "Save direct-install QR code PNG (e.g. iOS itms-services:// iTunes OTA link) to this file path")
	fs.BoolVar(&noQR, "no-qr", noQR, "Disable terminal ASCII QR output")
	fs.BoolVar(&jsonOut, "json", jsonOut, "Print structured JSON result")

	if err := fs.Parse(rest); err != nil {
		return 2
	}
	if positionalPath == "" && fs.NArg() > 0 {
		positionalPath = fs.Arg(0)
	}

	if !dryRun && (serverURL == "" || token == "") {
		fmt.Fprintln(stderr, "error: --server and --token (or ~/.config/droplane/config.toml) are required")
		return 1
	}

	ctx := context.Background()
	gitMeta := DetectGitMeta(cwd)

	params := UploadParams{
		App:         appSlug,
		AppName:     appName,
		Version:     version,
		BuildNumber: buildNumber,
		BundleID:    bundleID,
		Channel:     channel,
		Notes:       notes,
		CommitSHA:   gitMeta.CommitSHA,
		Branch:      gitMeta.Branch,
		TTL:         ttl,
	}

	var cleanups []func()
	defer func() {
		for _, fn := range cleanups {
			fn()
		}
	}()

	switch platform {
	case "web":
		params.Kind = model.KindWeb
		params.SPAFallback = &spaFallback
		src := firstNonEmptyStr(positionalPath, pcfg.Web.Dir, DetectWebDir(cwd))
		if src == "" {
			fmt.Fprintln(stderr, "error: no web directory or .zip specified/detected (pass path or build dist/ first)")
			return 1
		}
		fi, err := os.Stat(src)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		if fi.IsDir() {
			tmpZip := filepath.Join(os.TempDir(), fmt.Sprintf("droplane-web-%d.zip", time.Now().UnixNano()))
			count, sz, err := artifact.PackDirectoryToZip(src, tmpZip)
			if err != nil {
				fmt.Fprintf(stderr, "error packaging web dir: %v\n", err)
				return 1
			}
			cleanups = append(cleanups, func() { _ = os.Remove(tmpZip) })
			if !jsonOut {
				fmt.Fprintf(stderr, "Packed %d static files from %s (%d bytes)\n", count, src, sz)
			}
			params.FilePath = tmpZip
		} else {
			params.FilePath = src
		}

	case "android":
		params.Kind = model.KindAndroid
		apkPath := firstNonEmptyStr(positionalPath, pcfg.Android.APK, DetectAndroidAPK(cwd))
		if apkPath == "" {
			fmt.Fprintln(stderr, "error: no .apk specified or detected")
			return 1
		}
		if _, err := os.Stat(apkPath); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		params.FilePath = apkPath

	case "ios":
		iosOpts := signer.IOSOptions{
			TeamID:           teamID,
			SigningIdentity:  signIdentity,
			ProvisionProfile: expandHome(profilePath),
			EntitlementsPath: expandHome(entitlements),
			ASCKeyID:         ascKeyID,
			ASCIssuerID:      ascIssuerID,
			ASCKeyPath:       expandHome(ascKeyPath),
			ForceResign:      forceResign,
			DryRun:           dryRun,
		}
		src := firstNonEmptyStr(positionalPath, pcfg.IOS.Archive, pcfg.IOS.IPA, DetectIOSArtifact(cwd))

		switch strings.ToLower(iosMode) {
		case "adhoc", "ad-hoc":
			params.Kind = model.KindIOSAdHoc
			if src == "" {
				fmt.Fprintln(stderr, "error: no .xcarchive, .ipa, or .app specified/detected for iOS Ad-Hoc")
				return 1
			}
			if resignRemote {
				params.FilePath = src
				params.Resign = true
			} else {
				prep, err := signer.PrepareAdHocIPA(ctx, src, iosOpts)
				if err != nil {
					fmt.Fprintf(stderr, "error preparing iOS Ad-Hoc IPA: %v\n", err)
					return 1
				}
				cleanups = append(cleanups, prep.Cleanup)
				params.FilePath = prep.Path
				if params.AppName == "" {
					params.AppName = prep.AppName
				}
				if params.BundleID == "" {
					params.BundleID = prep.BundleID
				}
				if params.Version == "" {
					params.Version = prep.Version
				}
				if params.BuildNumber == "" {
					params.BuildNumber = prep.BuildNumber
				}
			}

		case "trollstore", "troll":
			params.Kind = model.KindIOSTrollStore
			if src == "" {
				fmt.Fprintln(stderr, "error: no .xcarchive, .ipa, .tipa, or .app specified/detected for TrollStore")
				return 1
			}
			prep, err := signer.PrepareTrollStorePackage(ctx, src, iosOpts)
			if err != nil {
				fmt.Fprintf(stderr, "error preparing TrollStore package: %v\n", err)
				return 1
			}
			cleanups = append(cleanups, prep.Cleanup)
			params.FilePath = prep.Path
			if params.AppName == "" {
				params.AppName = prep.AppName
			}
			if params.BundleID == "" {
				params.BundleID = prep.BundleID
			}
			if params.Version == "" {
				params.Version = prep.Version
			}
			if params.BuildNumber == "" {
				params.BuildNumber = prep.BuildNumber
			}

		case "testflight", "tf":
			params.Kind = model.KindIOSTestFlight
			if tfURL == "" {
				fmt.Fprintln(stderr, "error: --tf-url (e.g. https://testflight.apple.com/join/XXXXXXXX) is required for TestFlight mode")
				return 1
			}
			params.ExternalURL = tfURL
			params.TFStatus = tfStatus
			if !skipUploadASC && src != "" {
				prep, err := signer.UploadToTestFlight(ctx, src, iosOpts)
				if err != nil {
					fmt.Fprintf(stderr, "error uploading to TestFlight: %v\n", err)
					return 1
				}
				cleanups = append(cleanups, prep.Cleanup)
				if params.AppName == "" {
					params.AppName = prep.AppName
				}
				if params.BundleID == "" {
					params.BundleID = prep.BundleID
				}
				if params.Version == "" {
					params.Version = prep.Version
				}
				if params.BuildNumber == "" {
					params.BuildNumber = prep.BuildNumber
				}
			} else if src != "" {
				if info, err := artifact.ParseIPA(src); err == nil {
					if params.AppName == "" {
						params.AppName = info.AppName
					}
					if params.BundleID == "" {
						params.BundleID = info.BundleID
					}
					if params.Version == "" {
						params.Version = info.Version
					}
					if params.BuildNumber == "" {
						params.BuildNumber = info.BuildNumber
					}
				}
			}

		default:
			fmt.Fprintf(stderr, "error: unknown iOS --mode %q (expected: adhoc, trollstore, testflight)\n", iosMode)
			return 2
		}

	default:
		fmt.Fprintf(stderr, "error: unknown platform %q (expected: web, android, ios)\n", platform)
		return 2
	}

	if dryRun {
		summary := map[string]any{
			"dry_run":      true,
			"kind":         params.Kind,
			"app":          params.App,
			"app_name":     params.AppName,
			"version":      params.Version,
			"build_number": params.BuildNumber,
			"bundle_id":    params.BundleID,
			"artifact":     params.FilePath,
			"external_url": params.ExternalURL,
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(summary)
		return 0
	}

	client := NewClient(strings.TrimRight(serverURL, "/"), token)
	res, err := client.CreateRelease(ctx, params)
	if err != nil {
		fmt.Fprintf(stderr, "publish failed: %v\n", err)
		return 1
	}

	if qrOutPath != "" {
		pngBytes, err := artifact.GenerateQRPNG(res.URLs.LandingURL, 360)
		if err != nil {
			fmt.Fprintf(stderr, "warning: failed to generate QR png: %v\n", err)
		} else if err := os.WriteFile(qrOutPath, pngBytes, 0o644); err != nil {
			fmt.Fprintf(stderr, "warning: failed to write %s: %v\n", qrOutPath, err)
		}
	}
	if qrInstallPath != "" && res.URLs.InstallURL != "" {
		pngBytes, err := artifact.GenerateQRPNG(res.URLs.InstallURL, 360)
		if err != nil {
			fmt.Fprintf(stderr, "warning: failed to generate install QR png: %v\n", err)
		} else if err := os.WriteFile(qrInstallPath, pngBytes, 0o644); err != nil {
			fmt.Fprintf(stderr, "warning: failed to write %s: %v\n", qrInstallPath, err)
		}
	}

	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		return 0
	}

	fmt.Fprintf(stdout, "\nPublished %s (%s)\n", res.AppName, res.Kind.Label())
	fmt.Fprintf(stdout, "  Token:       %s\n", res.Token)
	fmt.Fprintf(stdout, "  Landing URL: %s\n", res.URLs.LandingURL)
	if res.URLs.WebPreviewURL != "" {
		fmt.Fprintf(stdout, "  Web Preview: %s\n", res.URLs.WebPreviewURL)
	}
	if res.URLs.DownloadURL != "" {
		fmt.Fprintf(stdout, "  Download:    %s\n", res.URLs.DownloadURL)
	}
	if res.URLs.ManifestURL != "" {
		fmt.Fprintf(stdout, "  OTA plist:   %s\n", res.URLs.ManifestURL)
	}
	if res.URLs.InstallURL != "" && res.URLs.InstallURL != res.URLs.LandingURL {
		fmt.Fprintf(stdout, "  Install URL: %s\n", res.URLs.InstallURL)
	}
	if res.URLs.QRInstallPNGURL != "" {
		fmt.Fprintf(stdout, "  Install QR:  %s\n", res.URLs.QRInstallPNGURL)
	}
	if res.ExternalURL != "" {
		fmt.Fprintf(stdout, "  TestFlight:  %s\n", res.ExternalURL)
	}
	if res.Version != "" || res.BuildNumber != "" {
		fmt.Fprintf(stdout, "  Version:     %s (%s)\n", res.Version, res.BuildNumber)
	}
	if res.ExpiresAt != nil {
		fmt.Fprintf(stdout, "  Expires At:  %s\n", res.ExpiresAt.Local().Format(time.RFC3339))
	} else {
		fmt.Fprintf(stdout, "  Expires At:  never\n")
	}
	if qrOutPath != "" {
		fmt.Fprintf(stdout, "  QR PNG:      %s\n", qrOutPath)
	}
	if qrInstallPath != "" {
		fmt.Fprintf(stdout, "  Install PNG: %s\n", qrInstallPath)
	}
	if !noQR {
		if qrText, err := artifact.GenerateQRTerminal(res.URLs.LandingURL); err == nil {
			fmt.Fprintf(stdout, "\n%s", qrText)
		}
	}
	return 0
}

func runList(args []string, stdout, stderr io.Writer) int {
	gcfg, err := LoadGlobalConfig("")
	if err != nil {
		fmt.Fprintf(stderr, "config error: %v\n", err)
		return 1
	}
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		serverURL     = gcfg.Server
		token         = gcfg.Token
		app           = ""
		kind          = ""
		includeClosed = false
		limit         = 50
		jsonOut       = false
	)
	fs.StringVar(&serverURL, "server", serverURL, "Droplane server URL")
	fs.StringVar(&token, "token", token, "Admin token")
	fs.StringVar(&app, "app", "", "Filter by app slug")
	fs.StringVar(&kind, "kind", "", "Filter by kind")
	fs.BoolVar(&includeClosed, "all", false, "Include expired/revoked releases")
	fs.IntVar(&limit, "limit", 50, "Max results")
	fs.BoolVar(&jsonOut, "json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	client := NewClient(strings.TrimRight(serverURL, "/"), token)
	list, err := client.ListReleases(context.Background(), app, kind, includeClosed, limit)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(list)
		return 0
	}
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "TOKEN\tAPP\tKIND\tVERSION\tLANDING URL")
	for _, r := range list {
		ver := r.Version
		if r.BuildNumber != "" {
			ver = fmt.Sprintf("%s(%s)", ver, r.BuildNumber)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", r.Token, r.AppSlug, r.Kind, ver, r.URLs.LandingURL)
	}
	_ = tw.Flush()
	return 0
}

func runRevoke(args []string, stdout, stderr io.Writer) int {
	gcfg, err := LoadGlobalConfig("")
	if err != nil {
		fmt.Fprintf(stderr, "config error: %v\n", err)
		return 1
	}
	fs := flag.NewFlagSet("revoke", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		serverURL = gcfg.Server
		token     = gcfg.Token
	)
	fs.StringVar(&serverURL, "server", serverURL, "Droplane server URL")
	fs.StringVar(&token, "token", token, "Admin token")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: droplane revoke [--server ...] [--token ...] <release-token>")
		return 2
	}
	relToken := fs.Arg(0)
	client := NewClient(strings.TrimRight(serverURL, "/"), token)
	if err := client.RevokeRelease(context.Background(), relToken); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Revoked release %s\n", relToken)
	return 0
}

func runStats(args []string, stdout, stderr io.Writer) int {
	gcfg, err := LoadGlobalConfig("")
	if err != nil {
		fmt.Fprintf(stderr, "config error: %v\n", err)
		return 1
	}
	fs := flag.NewFlagSet("stats", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		serverURL = gcfg.Server
		token     = gcfg.Token
	)
	fs.StringVar(&serverURL, "server", serverURL, "Droplane server URL")
	fs.StringVar(&token, "token", token, "Admin token")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	client := NewClient(strings.TrimRight(serverURL, "/"), token)
	st, err := client.Stats(context.Background())
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(st)
	return 0
}

func runDoctor(args []string, stdout, stderr io.Writer) int {
	cfgPath := DefaultConfigPath()
	gcfg, err := LoadGlobalConfig(cfgPath)
	fmt.Fprintf(stdout, "Droplane Doctor (%s/%s)\n", runtime.GOOS, runtime.GOARCH)
	fmt.Fprintf(stdout, "Config path: %s\n", cfgPath)
	if err != nil {
		fmt.Fprintf(stdout, "  [FAIL] config parse: %v\n", err)
	} else if fi, statErr := os.Stat(cfgPath); statErr == nil {
		perm := fi.Mode().Perm()
		if perm&0o077 != 0 {
			fmt.Fprintf(stdout, "  [WARN] config mode is %04o; recommend chmod 600 %s\n", perm, cfgPath)
		} else {
			fmt.Fprintf(stdout, "  [OK]   config permissions %04o\n", perm)
		}
	} else {
		fmt.Fprintf(stdout, "  [INFO] config not created yet (run `droplane init`)\n")
	}

	fmt.Fprintln(stdout, "\nLocal Toolchain:")
	for _, bin := range []string{"xcodebuild", "codesign", "xcrun", "security", "zsign", "ldid", "git"} {
		if p, err := exec.LookPath(bin); err == nil {
			fmt.Fprintf(stdout, "  [OK]   %-12s %s\n", bin, p)
		} else {
			fmt.Fprintf(stdout, "  [MISS] %-12s not in PATH\n", bin)
		}
	}

	if gcfg.IOS.ASCKeyPath != "" {
		if _, err := os.Stat(gcfg.IOS.ASCKeyPath); err == nil {
			fmt.Fprintf(stdout, "  [OK]   ASC .p8 key  %s\n", gcfg.IOS.ASCKeyPath)
		} else {
			fmt.Fprintf(stdout, "  [FAIL] ASC .p8 key  missing at %s\n", gcfg.IOS.ASCKeyPath)
		}
	}

	if gcfg.Server != "" {
		fmt.Fprintf(stdout, "\nServer Connectivity (%s):\n", gcfg.Server)
		client := NewClient(gcfg.Server, gcfg.Token)
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		if err := client.Health(ctx); err != nil {
			fmt.Fprintf(stdout, "  [FAIL] /healthz: %v\n", err)
		} else {
			fmt.Fprintf(stdout, "  [OK]   /healthz reachable\n")
		}
		if gcfg.Token != "" {
			if _, err := client.Stats(ctx); err != nil {
				fmt.Fprintf(stdout, "  [INFO] /api/v1/stats: %v (normal if using upload-only token)\n", err)
			} else {
				fmt.Fprintf(stdout, "  [OK]   admin token authenticated\n")
			}
		}
	}
	return 0
}

func runInit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		project = false
		force   = false
	)
	fs.BoolVar(&project, "project", false, "Create .droplane.yaml in current directory instead of global config")
	fs.BoolVar(&force, "force", false, "Overwrite existing file")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if project {
		cwd, _ := os.Getwd()
		target := filepath.Join(cwd, ".droplane.yaml")
		if !force {
			if _, err := os.Stat(target); err == nil {
				fmt.Fprintf(stderr, "error: %s already exists (use --force)\n", target)
				return 1
			}
		}
		slug := DetectAppSlug(cwd)
		tpl := fmt.Sprintf(`# Optional non-sensitive project configuration for Droplane
app: %s
app_name: %s
ttl: 7d

web:
  dir: dist
  spa_fallback: true

android:
  apk: ""

ios:
  default_mode: adhoc # adhoc | trollstore | testflight
  testflight_url: ""
`, slug, slug)
		if err := os.WriteFile(target, []byte(tpl), 0o644); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "Created %s\n", target)
		return 0
	}

	p := DefaultConfigPath()
	if err := WriteGlobalTemplate(p, force); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Created %s (mode 0600)\n", p)
	return 0
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}
