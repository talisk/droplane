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
	Version = "0.2.0-dev"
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
	case "group":
		return runGroup(args[1:], stdout, stderr)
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
	case "admin":
		return runAdmin(args[1:], stdout, stderr)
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
  droplane publish <web|android|ios|bundle> ...  Package, sign (iOS), and publish one or multiple artifacts
  droplane group   <create|revoke> ...           Create or revoke a multi-OS routing release group
  droplane list    [--app ...] [--kind ...]      List active releases
  droplane revoke  <token>                       Revoke a release and delete stored files
  droplane stats   [--json]                      Show server storage & release metrics
  droplane doctor  [flags]                       Check local signing toolchain, server health, and token auth
  droplane init    [--project] [--force]         Create ~/.config/droplane/config.toml or .droplane.yaml
  droplane admin   <hash-password|reset-2fa|reset-password>  Offline admin password & 2FA recovery helpers
  droplane version                               Print binary version

iOS publish modes (--mode):
  adhoc       Apple Developer Ad-Hoc OTA (itms-services://) — auto-signs .xcarchive/.ipa on macOS
  trollstore  TrollStore permanent install (apple-magnifier:// + .tipa) — strips profile & pseudo-signs
  testflight  Upload via xcrun altool (ASC API Key) & publish unified TestFlight acceptance card
`)
}

func runServe(args []string, stdout, stderr io.Writer) int {
	cfg := server.DefaultConfig()
	cfg.Version = Version
	cfg.Commit = Commit
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var adminTokenFlag string
	fs.StringVar(&cfg.ListenAddr, "listen", cfg.ListenAddr, "HTTP listen address")
	fs.StringVar(&cfg.BaseURL, "base-url", cfg.BaseURL, "Public base URL (e.g. https://drop.example.com)")
	fs.StringVar(&cfg.PreviewDomain, "preview-domain", cfg.PreviewDomain, "Wildcard preview domain for Web releases (e.g. p.example.com)")
	fs.StringVar(&cfg.DataDir, "data-dir", cfg.DataDir, "Data directory for SQLite and artifacts")
	fs.StringVar(&adminTokenFlag, "admin-token", "", "Admin API/UI token (visible in process listings, prefer DROPLANE_ADMIN_TOKEN)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if adminTokenFlag != "" {
		fmt.Fprintln(stderr, "warning: --admin-token is visible in process listings. Use DROPLANE_ADMIN_TOKEN instead.")
		cfg.AdminToken = strings.TrimSpace(adminTokenFlag)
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
		ReadTimeout:       15 * time.Minute,
		WriteTimeout:      15 * time.Minute,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
	}()

	for _, w := range srv.StartupWarnings() {
		fmt.Fprintf(stderr, "warning: %s\n", w)
	}
	fmt.Fprintf(stdout, "Droplane %s listening on %s (base=%s preview_domain=%q)\n",
		Version, cfg.ListenAddr, cfg.BaseURL, cfg.PreviewDomain)
	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		fmt.Fprintf(stderr, "server error: %v\n", err)
		return 1
	}
	return 0
}

func printPublishUsage(w io.Writer) {
	fmt.Fprint(w, `Usage:
  droplane publish web     [path] [flags]   Pack a build directory (e.g. ./dist) or .zip and publish a Web preview
  droplane publish android [apk]  [flags]   Upload an Android .apk and generate mobile install page + QR
  droplane publish ios     [path] [flags]   Publish iOS build (--mode adhoc|trollstore|testflight)
  droplane publish bundle  [flags]          Publish multiple platforms under one smart-routing QR (/g/<token>)

Run `+"`droplane publish <platform> --help`"+` for platform-specific flags.
`)
}

func runPublish(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printPublishUsage(stderr)
		return 2
	}

	platform := strings.ToLower(args[0])
	if platform == "help" || platform == "-h" || platform == "--help" {
		printPublishUsage(stdout)
		return 0
	}
	if platform == "bundle" || platform == "multi" {
		return runPublishBundle(args[1:], stdout, stderr)
	}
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
		appSlug          = firstNonEmptyStr(pcfg.App, DetectAppSlug(cwd))
		appName          = pcfg.AppName
		version          = ""
		buildNumber      = ""
		bundleID         = ""
		channel          = pcfg.Channel
		notes            = ""
		ttl              = firstNonEmptyStr(pcfg.TTL, gcfg.DefaultTTL)
		iosMode          = firstNonEmptyStr(pcfg.IOS.DefaultMode, "adhoc")
		teamID           = gcfg.IOS.TeamID
		signIdentity     = gcfg.IOS.SigningIdentity
		profilePath      = gcfg.IOS.AdHocProfile
		entitlements     = pcfg.IOS.Entitlements
		ascKeyID         = gcfg.IOS.ASCKeyID
		ascIssuerID      = gcfg.IOS.ASCIssuerID
		ascKeyPath       = gcfg.IOS.ASCKeyPath
		tfURL            = pcfg.IOS.TestFlightURL
		tfStatus         = "UPLOADED"
		spaFallback      = true
		allowProjectRoot = false
		forceResign      = false
		resignRemote     = false
		skipUploadASC    = false
		dryRun           = false
		silent           = false
		qrOutPath        = ""
		qrInstallPath    = ""
		noQR             = false
		jsonOut          = false
	)
	if pcfg.Web.SPAFallback != nil {
		spaFallback = *pcfg.Web.SPAFallback
	}

	var serverFlag, tokenFlag string
	fs.StringVar(&serverFlag, "server", "", "Droplane server base URL (overrides config/env)")
	fs.StringVar(&tokenFlag, "token", "", "Droplane upload/admin Bearer token (overrides config/env)")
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
	fs.BoolVar(&allowProjectRoot, "allow-project-root", false, "Explicitly allow packaging a Web directory that contains project root markers (.git, package.json, etc.)")
	fs.BoolVar(&forceResign, "resign", forceResign, "Force local iOS re-signing / repackaging")
	fs.BoolVar(&resignRemote, "resign-remote", resignRemote, "Request server-side zsign re-signing for iOS Ad-Hoc (requires a .ipa file)")
	fs.BoolVar(&skipUploadASC, "skip-asc-upload", skipUploadASC, "Register TestFlight card without running xcrun altool")
	fs.BoolVar(&dryRun, "dry-run", dryRun, "Validate and prepare artifact locally without uploading")
	fs.BoolVar(&silent, "silent", silent, "Suppress webhook/Bark push notification for this release")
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
	if resignRemote {
		if platform != "ios" || (!strings.EqualFold(iosMode, "adhoc") && !strings.EqualFold(iosMode, "ad-hoc")) || forceResign {
			fmt.Fprintln(stderr, "error: --resign-remote requires iOS Ad-Hoc mode without --resign")
			return 2
		}
		positionalPath = firstNonEmptyStr(positionalPath, pcfg.IOS.IPA, pcfg.IOS.Archive, DetectIOSArtifact(cwd))
		if err := checkRemoteIPA(positionalPath); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
	}

	var client *Client
	if !dryRun {
		serverURL, token, resolveErr := ResolveServerAndToken(gcfg, serverFlag, tokenFlag)
		if resolveErr != nil {
			fmt.Fprintf(stderr, "error: %v\n", resolveErr)
			return 1
		}
		client, resolveErr = NewClientWithCA(serverURL, token, gcfg.CAFile)
		if resolveErr != nil {
			fmt.Fprintf(stderr, "error: %v\n", resolveErr)
			return 1
		}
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
		Silent:      silent,
		TTL:         ttl,
	}

	var cleanups []func()
	defer func() {
		for _, fn := range cleanups {
			fn()
		}
	}()

	var webFiles []string

	switch platform {
	case "web":
		params.Kind = model.KindWeb
		params.SPAFallback = &spaFallback
		src := firstNonEmptyStr(positionalPath, pcfg.Web.Dir, DetectWebDir(cwd))
		if src == "" {
			fmt.Fprintln(stderr, "error: no web build directory (e.g. dist/, build/, out/) or .zip specified/detected; pass an explicit build path")
			return 1
		}
		filePath, files, sz, packedDir, err := prepareWebBundle(src, allowProjectRoot, &cleanups)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		webFiles = files
		if packedDir && !jsonOut {
			fmt.Fprintf(stderr, "Packed %d static files from %s (%d bytes)\n", len(files), src, sz)
		}
		params.FilePath = filePath

	case "android":
		params.Kind = model.KindAndroid
		apkPath := firstNonEmptyStr(positionalPath, pcfg.Android.APK, DetectAndroidAPK(cwd))
		if apkPath == "" {
			fmt.Fprintln(stderr, "error: no .apk specified or detected")
			return 1
		}
		if err := checkArtifactFile(apkPath); err != nil {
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

		mode := strings.ToLower(iosMode)
		if !dryRun {
			trollStore := mode == "trollstore" || mode == "troll"
			remoteSign := resignRemote && (mode == "adhoc" || mode == "ad-hoc")
			if err := client.checkPublishPolicy(ctx, trollStore, remoteSign); err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return 1
			}
		}
		switch mode {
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
			if err := model.ValidateTestFlightURL(tfURL); err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return 1
			}
			params.ExternalURL = strings.TrimSpace(tfURL)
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
		fmt.Fprintf(stderr, "error: unknown platform %q (expected: web, android, ios, bundle)\n", platform)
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
		if len(webFiles) > 0 {
			summary["files"] = webFiles
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(summary)
		return 0
	}

	res, err := client.CreateRelease(ctx, params)
	if err != nil {
		fmt.Fprintf(stderr, "publish failed: %v\n", err)
		return 1
	}

	if qrOutPath != "" {
		pngBytes, err := artifact.GenerateQRPNG(res.URLs.LandingURL, 360)
		if err != nil {
			fmt.Fprintf(stderr, "warning: failed to generate QR png: %v\n", err)
		} else if err := writePrivateFileAtomic(qrOutPath, pngBytes); err != nil {
			fmt.Fprintf(stderr, "warning: failed to write %s: %v\n", qrOutPath, err)
		}
	}
	if qrInstallPath != "" && res.URLs.InstallURL != "" {
		pngBytes, err := artifact.GenerateQRPNG(res.URLs.InstallURL, 360)
		if err != nil {
			fmt.Fprintf(stderr, "warning: failed to generate install QR png: %v\n", err)
		} else if err := writePrivateFileAtomic(qrInstallPath, pngBytes); err != nil {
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
		app           = ""
		kind          = ""
		includeClosed = false
		limit         = 50
		jsonOut       = false
	)
	var serverFlag, tokenFlag string
	fs.StringVar(&serverFlag, "server", "", "Droplane server URL (overrides config/env)")
	fs.StringVar(&tokenFlag, "token", "", "Admin token (overrides config/env)")
	fs.StringVar(&app, "app", "", "Filter by app slug")
	fs.StringVar(&kind, "kind", "", "Filter by kind")
	fs.BoolVar(&includeClosed, "all", false, "Include expired/revoked releases")
	fs.IntVar(&limit, "limit", 50, "Max results")
	fs.BoolVar(&jsonOut, "json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	serverURL, token, err := ResolveServerAndToken(gcfg, serverFlag, tokenFlag)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	client, err := NewClientWithCA(strings.TrimRight(serverURL, "/"), token, gcfg.CAFile)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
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
	var serverFlag, tokenFlag string
	fs.StringVar(&serverFlag, "server", "", "Droplane server URL (overrides config/env)")
	fs.StringVar(&tokenFlag, "token", "", "Admin token (overrides config/env)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: droplane revoke [--server ...] [--token ...] <release-token>")
		return 2
	}
	serverURL, token, err := ResolveServerAndToken(gcfg, serverFlag, tokenFlag)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	relToken := fs.Arg(0)
	client, err := NewClientWithCA(strings.TrimRight(serverURL, "/"), token, gcfg.CAFile)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	res, err := client.RevokeRelease(context.Background(), relToken)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if !res.FilesDeleted {
		fmt.Fprintf(stdout, "Revoked access for release %s (files pending cleanup; run gc to reclaim disk)\n", relToken)
		if res.CleanupError != "" {
			fmt.Fprintf(stderr, "warning: %s\n", res.CleanupError)
		}
		return 3
	}
	if (res.MetadataCleared != nil && !*res.MetadataCleared) || res.CleanupError != "" {
		fmt.Fprintf(stdout, "Revoked release %s (deleted files, reclaimed %d bytes; database space metadata pending gc cleanup)\n", relToken, res.ReclaimedBytes)
		if res.CleanupError != "" {
			fmt.Fprintf(stderr, "warning: %s\n", res.CleanupError)
		}
		return 3
	}
	fmt.Fprintf(stdout, "Revoked release %s (deleted files, reclaimed %d bytes)\n", relToken, res.ReclaimedBytes)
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
	var serverFlag, tokenFlag string
	var jsonOut bool
	fs.StringVar(&serverFlag, "server", "", "Droplane server URL (overrides config/env)")
	fs.StringVar(&tokenFlag, "token", "", "Admin token (overrides config/env)")
	fs.BoolVar(&jsonOut, "json", true, "Print JSON metrics output")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	serverURL, token, err := ResolveServerAndToken(gcfg, serverFlag, tokenFlag)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	client, err := NewClientWithCA(strings.TrimRight(serverURL, "/"), token, gcfg.CAFile)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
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
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var serverFlag, tokenFlag, caFlag string
	fs.StringVar(&serverFlag, "server", "", "Droplane server URL (overrides config/env)")
	fs.StringVar(&tokenFlag, "token", "", "Droplane Bearer token (overrides config/env)")
	fs.StringVar(&caFlag, "ca-file", "", "Optional PEM root CA file (overrides config/env)")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}

	cfgPath := DefaultConfigPath()
	gcfg, err := LoadGlobalConfig(cfgPath)
	hasFailure := false

	fmt.Fprintf(stdout, "Droplane Doctor (%s/%s)\n", runtime.GOOS, runtime.GOARCH)
	fmt.Fprintf(stdout, "Config path: %s\n", cfgPath)
	if err != nil {
		fmt.Fprintf(stdout, "  [FAIL] config parse: %v\n", err)
		hasFailure = true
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

	caFile := gcfg.CAFile
	if strings.TrimSpace(caFlag) != "" {
		caFile = expandHome(strings.TrimSpace(caFlag))
	}
	if caFile != "" {
		if _, statErr := os.Stat(caFile); statErr == nil {
			fmt.Fprintf(stdout, "  [OK]   custom CA file %s\n", caFile)
		} else {
			fmt.Fprintf(stdout, "  [FAIL] custom CA file missing at %s\n", caFile)
			hasFailure = true
		}
	}

	fmt.Fprintln(stdout, "\nLocal Toolchain:")
	for _, bin := range []string{"xcodebuild", "codesign", "xcrun", "security", "zsign", "ldid", "git"} {
		if p, lookErr := exec.LookPath(bin); lookErr == nil {
			fmt.Fprintf(stdout, "  [OK]   %-12s %s\n", bin, p)
		} else {
			fmt.Fprintf(stdout, "  [MISS] %-12s not in PATH\n", bin)
		}
	}

	if gcfg.IOS.ASCKeyPath != "" {
		if _, statErr := os.Stat(gcfg.IOS.ASCKeyPath); statErr == nil {
			fmt.Fprintf(stdout, "  [OK]   ASC .p8 key  %s\n", gcfg.IOS.ASCKeyPath)
		} else {
			fmt.Fprintf(stdout, "  [FAIL] ASC .p8 key  missing at %s\n", gcfg.IOS.ASCKeyPath)
			hasFailure = true
		}
	}

	targetServer := strings.TrimRight(strings.TrimSpace(serverFlag), "/")
	if targetServer == "" {
		targetServer = strings.TrimRight(strings.TrimSpace(gcfg.Server), "/")
	}
	targetToken := strings.TrimSpace(tokenFlag)
	if targetToken == "" && strings.TrimSpace(serverFlag) == "" {
		targetToken = strings.TrimSpace(gcfg.Token)
	} else if targetToken == "" && strings.TrimSpace(serverFlag) != "" {
		if _, resolvedTok, resErr := ResolveServerAndToken(gcfg, serverFlag, ""); resErr == nil {
			targetToken = resolvedTok
		}
	}

	if targetServer == "" {
		fmt.Fprintln(stdout, "\nServer Connectivity:")
		fmt.Fprintf(stdout, "  [WARN] server not configured yet (edit %s or set DROPLANE_SERVER)\n", cfgPath)
		if hasFailure {
			return 1
		}
		return 0
	}

	fmt.Fprintf(stdout, "\nServer Connectivity (%s):\n", targetServer)
	client, clientErr := NewClientWithCA(targetServer, targetToken, caFile)
	if clientErr != nil {
		fmt.Fprintf(stdout, "  [FAIL] client init: %v\n", clientErr)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	healthOK := false
	if healthErr := client.Health(ctx); healthErr != nil {
		fmt.Fprintf(stdout, "  [FAIL] /healthz: %v\n", healthErr)
		lowerErr := strings.ToLower(healthErr.Error())
		if strings.Contains(lowerErr, "x509:") || strings.Contains(lowerErr, "certificate") || strings.Contains(lowerErr, "unknown authority") {
			fmt.Fprintf(stdout, "         hint: for private/self-signed CA, set ca_file in %s, DROPLANE_CA_FILE, or SSL_CERT_FILE=/path/to/ca.crt\n", cfgPath)
		}
		hasFailure = true
	} else {
		fmt.Fprintf(stdout, "  [OK]   /healthz reachable\n")
		healthOK = true
	}

	if targetToken == "" {
		fmt.Fprintf(stdout, "  [WARN] token not configured yet (set token in %s or DROPLANE_TOKEN)\n", cfgPath)
	} else if healthOK {
		who, statusCode, whoErr := client.AuthWhoAmI(ctx)
		if whoErr == nil && who != nil {
			scopeDetail := ""
			if len(who.AllowedApps) > 0 {
				scopeDetail = fmt.Sprintf(", apps=%s", strings.Join(who.AllowedApps, "+"))
			}
			fmt.Fprintf(stdout, "  [OK]   token authenticated (role=%s%s)\n", who.Role, scopeDetail)
			if who.AllowTrollStore != nil && !*who.AllowTrollStore {
				fmt.Fprintln(stdout, "  [INFO] ios-trollstore publishing is disabled on this server")
			}
		} else if statusCode == http.StatusNotFound {
			// Fallback for older Droplane servers without /api/v1/auth/whoami.
			if _, stErr := client.Stats(ctx); stErr != nil {
				fmt.Fprintf(stdout, "  [INFO] /api/v1/stats: %v (normal if using upload-only token on an older server)\n", stErr)
			} else {
				fmt.Fprintf(stdout, "  [OK]   admin token authenticated\n")
			}
		} else if statusCode == http.StatusUnauthorized {
			fmt.Fprintf(stdout, "  [FAIL] token rejected by server (%v)\n", whoErr)
			hasFailure = true
		} else {
			fmt.Fprintf(stdout, "  [FAIL] /api/v1/auth/whoami: %v\n", whoErr)
			hasFailure = true
		}
	}

	if hasFailure {
		return 1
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

func writePrivateFileAtomic(targetPath string, data []byte) error {
	if li, err := os.Lstat(targetPath); err == nil {
		if li.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to overwrite symlink %q", targetPath)
		}
		if li.IsDir() {
			return fmt.Errorf("target path %q is a directory", targetPath)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".droplane-qr-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	success := false
	defer func() {
		if !success {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return err
	}
	success = true
	return nil
}

func prepareWebBundle(src string, allowProjectRoot bool, cleanups *[]func()) (filePath string, files []string, packedBytes int64, packedDir bool, err error) {
	li, err := os.Lstat(src)
	if err != nil {
		return "", nil, 0, false, err
	}
	if li.Mode()&os.ModeSymlink != 0 {
		return "", nil, 0, false, fmt.Errorf("refusing symlink web bundle source %q", src)
	}
	tmpDir, err := os.MkdirTemp("", "droplane-web-*")
	if err != nil {
		return "", nil, 0, false, fmt.Errorf("allocate private temp dir: %w", err)
	}
	// Register cleanup BEFORE packing/snapshotting so failed or interrupted runs never leave temp files behind.
	*cleanups = append(*cleanups, func() { _ = os.RemoveAll(tmpDir) })

	if li.IsDir() {
		if !allowProjectRoot && IsLikelyProjectRoot(src) {
			return "", nil, 0, false, fmt.Errorf("refusing to package project root %q (found repository/manifest files); pass a build output directory (e.g. ./dist) or --allow-project-root", src)
		}
		tmpZip := filepath.Join(tmpDir, "bundle.zip")
		packedFiles, sz, err := artifact.PackDirectoryToZipWithManifest(src, tmpZip)
		if err != nil {
			return "", nil, 0, false, fmt.Errorf("packaging web dir: %w", err)
		}
		return tmpZip, packedFiles, sz, true, nil
	}

	if !li.Mode().IsRegular() {
		return "", nil, 0, false, fmt.Errorf("web bundle %q must be a regular file or directory", src)
	}
	// Snapshot pre-built .zip into private 0700 temp dir BEFORE inspecting so inspection and upload
	// operate on the exact same immutable file (eliminating TOCTOU between InspectWebZip and upload).
	in, err := os.Open(src)
	if err != nil {
		return "", nil, 0, false, err
	}
	inStat, statErr := in.Stat()
	if statErr != nil || !inStat.Mode().IsRegular() {
		_ = in.Close()
		return "", nil, 0, false, fmt.Errorf("web bundle %q is not a regular file", src)
	}
	snapZip := filepath.Join(tmpDir, "snapshot.zip")
	out, err := os.OpenFile(snapZip, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		_ = in.Close()
		return "", nil, 0, false, err
	}
	copied, copyErr := io.Copy(out, in)
	closeOutErr := out.Close()
	_ = in.Close()
	if copyErr != nil {
		return "", nil, 0, false, copyErr
	}
	if closeOutErr != nil {
		return "", nil, 0, false, closeOutErr
	}

	insp, err := artifact.InspectWebZip(snapZip)
	if err != nil {
		return "", nil, 0, false, err
	}
	if len(insp.SensitivePaths) > 0 {
		return "", nil, 0, false, fmt.Errorf("refusing web zip containing sensitive files: %s", strings.Join(insp.SensitivePaths, ", "))
	}
	return snapZip, insp.Files, copied, false, nil
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func printGroupUsage(w io.Writer) {
	fmt.Fprint(w, `Usage:
  droplane group create --tokens <tok1,tok2,...> [flags]  Combine existing releases into a unified OS-routing page (/g/<token>)
  droplane group revoke [--revoke-releases] <token>       Revoke a release group (and optionally cascade-delete child releases)

Run `+"`droplane group <create|revoke> --help`"+` for subcommand flags.
`)
}

func runGroup(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printGroupUsage(stderr)
		return 2
	}
	if args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		printGroupUsage(stdout)
		return 0
	}
	gcfg, err := LoadGlobalConfig("")
	if err != nil {
		fmt.Fprintf(stderr, "config error: %v\n", err)
		return 1
	}

	switch args[0] {
	case "create":
		fs := flag.NewFlagSet("group create", flag.ContinueOnError)
		fs.SetOutput(stderr)
		var (
			appSlug   = ""
			appName   = ""
			version   = ""
			notes     = ""
			ttl       = ""
			tokensCSV = ""
			qrOutPath = ""
			jsonOut   = false
		)
		var serverFlag, tokenFlag string
		fs.StringVar(&serverFlag, "server", "", "Droplane server URL (overrides config/env)")
		fs.StringVar(&tokenFlag, "token", "", "Upload or admin token (overrides config/env)")
		fs.StringVar(&appSlug, "app", "", "App slug")
		fs.StringVar(&appName, "name", "", "Display name")
		fs.StringVar(&version, "version", "", "Version string")
		fs.StringVar(&notes, "notes", "", "Release notes")
		fs.StringVar(&ttl, "ttl", "", "TTL duration override")
		fs.StringVar(&tokensCSV, "tokens", "", "Comma-separated release tokens to combine")
		fs.StringVar(&qrOutPath, "qr-out", "", "Save unified hub QR PNG to this path")
		fs.BoolVar(&jsonOut, "json", false, "JSON output")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		var tokens []string
		for _, part := range strings.Split(tokensCSV, ",") {
			if t := strings.TrimSpace(part); t != "" {
				tokens = append(tokens, t)
			}
		}
		tokens = append(tokens, fs.Args()...)
		if len(tokens) == 0 {
			fmt.Fprintln(stderr, "usage: droplane group create --tokens <tok1,tok2,...> [--app ...] [--json]")
			return 2
		}
		serverURL, token, err := ResolveServerAndToken(gcfg, serverFlag, tokenFlag)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		client, err := NewClientWithCA(strings.TrimRight(serverURL, "/"), token, gcfg.CAFile)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		grp, err := client.CreateGroup(context.Background(), CreateGroupParams{
			App:     appSlug,
			AppName: appName,
			Version: version,
			Notes:   notes,
			TTL:     ttl,
			Tokens:  tokens,
		})
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		if qrOutPath != "" {
			pngBytes, err := artifact.GenerateQRPNG(grp.URLs.GroupURL, 360)
			if err != nil {
				fmt.Fprintf(stderr, "warning: failed to generate hub QR png: %v\n", err)
			} else if err := writePrivateFileAtomic(qrOutPath, pngBytes); err != nil {
				fmt.Fprintf(stderr, "warning: failed to write %s: %v\n", qrOutPath, err)
			}
		}
		if jsonOut {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(grp)
			return 0
		}
		fmt.Fprintf(stdout, "Created Release Group %s\n  Routing Hub: %s\n  Hub QR PNG:  %s\n", grp.Token, grp.URLs.GroupURL, grp.URLs.QRPNGURL)
		return 0

	case "revoke", "rm":
		fs := flag.NewFlagSet("group revoke", flag.ContinueOnError)
		fs.SetOutput(stderr)
		var (
			revokeReleases = false
		)
		var serverFlag, tokenFlag string
		fs.StringVar(&serverFlag, "server", "", "Droplane server URL (overrides config/env)")
		fs.StringVar(&tokenFlag, "token", "", "Admin token (overrides config/env)")
		fs.BoolVar(&revokeReleases, "revoke-releases", false, "Also revoke and delete all child releases in this group")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if fs.NArg() != 1 {
			fmt.Fprintln(stderr, "usage: droplane group revoke [--revoke-releases] <group-token>")
			return 2
		}
		serverURL, token, err := ResolveServerAndToken(gcfg, serverFlag, tokenFlag)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		client, err := NewClientWithCA(strings.TrimRight(serverURL, "/"), token, gcfg.CAFile)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		res, err := client.RevokeGroup(context.Background(), fs.Arg(0), revokeReleases)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		if len(res.FailedTokens) > 0 || len(res.PendingCleanup) > 0 || len(res.PendingMetadataCleanup) > 0 {
			fmt.Fprintf(stdout, "Revoked release group %s with partial cascade failures (revoked=%d files_deleted=%d reclaimed=%d bytes)\n",
				fs.Arg(0), res.RevokedCount, res.FilesDeleted, res.ReclaimedBytes)
			if len(res.FailedTokens) > 0 {
				fmt.Fprintf(stderr, "warning: failed to revoke child tokens: %s\n", strings.Join(res.FailedTokens, ", "))
			}
			if len(res.PendingCleanup) > 0 {
				fmt.Fprintf(stderr, "warning: pending disk cleanup for child tokens: %s\n", strings.Join(res.PendingCleanup, ", "))
			}
			if len(res.PendingMetadataCleanup) > 0 {
				fmt.Fprintf(stderr, "warning: files deleted but db space metadata pending gc cleanup for child tokens: %s\n", strings.Join(res.PendingMetadataCleanup, ", "))
			}
			return 3
		}
		fmt.Fprintf(stdout, "Revoked release group %s (revoked=%d files_deleted=%d reclaimed=%d bytes)\n",
			fs.Arg(0), res.RevokedCount, res.FilesDeleted, res.ReclaimedBytes)
		return 0

	default:
		fmt.Fprintf(stderr, "unknown group subcommand %q (expected: create, revoke)\n", args[0])
		return 2
	}
}
