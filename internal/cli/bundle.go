package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/talisk/droplane/internal/artifact"
	"github.com/talisk/droplane/internal/model"
	"github.com/talisk/droplane/internal/server"
	"github.com/talisk/droplane/internal/signer"
)

func checkRemoteIPA(path string) error {
	if !strings.EqualFold(filepath.Ext(path), ".ipa") {
		return fmt.Errorf("--resign-remote requires a .ipa file. Export .xcarchive or .app locally first")
	}
	if err := checkArtifactFile(path); err != nil {
		return fmt.Errorf("--resign-remote requires a .ipa file: %w", err)
	}
	if _, err := artifact.ParseIPA(path); err != nil {
		return fmt.Errorf("invalid .ipa for --resign-remote: %w", err)
	}
	return nil
}

func runPublishBundle(args []string, stdout, stderr io.Writer) int {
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

	fs := flag.NewFlagSet("publish bundle", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		appSlug          = firstNonEmptyStr(pcfg.App, DetectAppSlug(cwd))
		appName          = pcfg.AppName
		version          = ""
		buildNumber      = ""
		channel          = pcfg.Channel
		notes            = ""
		ttl              = firstNonEmptyStr(pcfg.TTL, gcfg.DefaultTTL)
		webPath          = ""
		androidPath      = ""
		iosAdHocPath     = ""
		iosTrollPath     = ""
		iosTFPath        = ""
		tfURL            = pcfg.IOS.TestFlightURL
		skipUploadASC    = false
		spaFallback      = true
		allowProjectRoot = false
		resignRemote     = false
		teamID           = gcfg.IOS.TeamID
		signIdentity     = gcfg.IOS.SigningIdentity
		profilePath      = gcfg.IOS.AdHocProfile
		entitlements     = pcfg.IOS.Entitlements
		ascKeyID         = gcfg.IOS.ASCKeyID
		ascIssuerID      = gcfg.IOS.ASCIssuerID
		ascKeyPath       = gcfg.IOS.ASCKeyPath
		qrOutPath        = ""
		qrIOSOutPath     = ""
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
	fs.StringVar(&version, "version", version, "Version string")
	fs.StringVar(&buildNumber, "build", buildNumber, "Build number")
	fs.StringVar(&channel, "channel", channel, "Release channel")
	fs.StringVar(&notes, "notes", notes, "Release notes / changelog")
	fs.StringVar(&ttl, "ttl", ttl, "TTL duration (e.g. 24h, 7d, 30d, never)")
	fs.StringVar(&webPath, "web", "", "Path to Web dist directory or .zip")
	fs.StringVar(&androidPath, "android", "", "Path to Android .apk")
	fs.StringVar(&iosAdHocPath, "ios-adhoc", "", "Path to iOS .xcarchive, .ipa, or .app for Ad-Hoc OTA (.ipa only with --resign-remote)")
	fs.StringVar(&iosTrollPath, "ios-trollstore", "", "Path to iOS .xcarchive, .app, .ipa, or .tipa for TrollStore")
	fs.StringVar(&iosTFPath, "ios-testflight", "", "Optional iOS .xcarchive or .ipa for TestFlight upload")
	fs.StringVar(&tfURL, "ios-testflight-url", tfURL, "TestFlight invite/public URL (https://testflight.apple.com/join/...)")
	fs.BoolVar(&skipUploadASC, "skip-asc-upload", false, "Register TestFlight link without running xcrun altool")
	fs.BoolVar(&spaFallback, "spa", spaFallback, "Enable SPA fallback for Web preview")
	fs.BoolVar(&allowProjectRoot, "allow-project-root", false, "Explicitly allow packaging a Web directory that contains project root markers")
	fs.BoolVar(&resignRemote, "resign-remote", false, "Request server-side zsign re-signing for iOS Ad-Hoc (requires a .ipa file)")
	fs.StringVar(&teamID, "team-id", teamID, "Apple Developer Team ID")
	fs.StringVar(&signIdentity, "sign-identity", signIdentity, "macOS codesign identity")
	fs.StringVar(&profilePath, "profile", profilePath, "Path to .mobileprovision for manual Ad-Hoc signing")
	fs.StringVar(&entitlements, "entitlements", entitlements, "Custom entitlements.plist for TrollStore")
	fs.StringVar(&ascKeyID, "asc-key-id", ascKeyID, "App Store Connect API Key ID")
	fs.StringVar(&ascIssuerID, "asc-issuer-id", ascIssuerID, "App Store Connect API Issuer UUID")
	fs.StringVar(&ascKeyPath, "asc-key-path", ascKeyPath, "Path to AuthKey_<KeyID>.p8")
	fs.StringVar(&qrOutPath, "qr-out", "", "Save unified multi-OS routing hub QR PNG to this path")
	fs.StringVar(&qrIOSOutPath, "qr-ios-out", "", "Save iOS direct-install QR PNG (itms-services:// / TestFlight / TrollStore) to this path")
	fs.BoolVar(&noQR, "no-qr", false, "Disable terminal ASCII QR output")
	fs.BoolVar(&jsonOut, "json", false, "Print structured JSON result")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	if fs.NArg() > 0 {
		fmt.Fprintln(stderr, "error: publish bundle accepts only flags. Specify a platform flag for each artifact.")
		return 2
	}
	appSlug, err = model.NormalizeSlug(appSlug)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if ttl = strings.TrimSpace(ttl); ttl != "" {
		if _, err := server.ParseHumanDuration(ttl); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
	}
	hasTF := strings.TrimSpace(tfURL) != ""
	if iosTFPath != "" && !hasTF {
		fmt.Fprintln(stderr, "error: --ios-testflight requires --ios-testflight-url")
		return 2
	}
	if resignRemote {
		if err := checkRemoteIPA(iosAdHocPath); err != nil {
			fmt.Fprintf(stderr, "error: --ios-adhoc: %v\n", err)
			return 1
		}
	}
	if webPath == "" && androidPath == "" && iosAdHocPath == "" && iosTrollPath == "" && !hasTF {
		fmt.Fprintln(stderr, "error: specify at least one artifact flag (--web, --android, --ios-adhoc, --ios-trollstore, or --ios-testflight-url)")
		return 2
	}
	if hasTF {
		if err := model.ValidateTestFlightURL(tfURL); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
	}

	serverURL, token, err := ResolveServerAndToken(gcfg, serverFlag, tokenFlag)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	ctx := context.Background()
	gitMeta := DetectGitMeta(cwd)
	client, err := NewClientWithCA(strings.TrimRight(serverURL, "/"), token, gcfg.CAFile)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	who, err := client.publishPolicy(ctx, iosTrollPath != "", resignRemote)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if who != nil && len(who.AllowedApps) > 0 && !slices.Contains(who.AllowedApps, appSlug) {
		fmt.Fprintf(stderr, "error: token is not authorized for app %q\n", appSlug)
		return 1
	}
	iosOpts := signer.IOSOptions{
		TeamID:           teamID,
		SigningIdentity:  signIdentity,
		ProvisionProfile: expandHome(profilePath),
		EntitlementsPath: expandHome(entitlements),
		ASCKeyID:         ascKeyID,
		ASCIssuerID:      ascIssuerID,
		ASCKeyPath:       expandHome(ascKeyPath),
	}

	var cleanups []func()
	defer func() {
		for _, fn := range cleanups {
			fn()
		}
	}()

	var uploads []UploadParams
	baseParams := func(k model.Kind) UploadParams {
		return UploadParams{
			App:         appSlug,
			AppName:     appName,
			Kind:        k,
			Version:     version,
			BuildNumber: buildNumber,
			Channel:     channel,
			Notes:       notes,
			CommitSHA:   gitMeta.CommitSHA,
			Branch:      gitMeta.Branch,
			TTL:         ttl,
			Silent:      true, // send one unified group notification instead of N separate pings
		}
	}

	// Finish every local preparation before publishing, including before a
	// potentially irreversible App Store Connect upload. Keep routing order.
	if androidPath != "" {
		if err := checkArtifactFile(androidPath); err != nil {
			fmt.Fprintf(stderr, "android artifact error: %v\n", err)
			return 1
		}
		if _, err := artifact.ParseAPK(androidPath); err != nil {
			fmt.Fprintf(stderr, "android artifact error: %v\n", err)
			return 1
		}
	}
	if webPath != "" {
		webPath, _, _, _, err = prepareWebBundle(webPath, allowProjectRoot, &cleanups)
		if err != nil {
			fmt.Fprintf(stderr, "web artifact error: %v\n", err)
			return 1
		}
	}
	fromPrepared := func(kind model.Kind, prep *signer.PreparedArtifact) UploadParams {
		cleanups = append(cleanups, prep.Cleanup)
		p := baseParams(kind)
		p.FilePath = prep.Path
		p.AppName = firstNonEmptyStr(p.AppName, prep.AppName)
		p.Version = firstNonEmptyStr(p.Version, prep.Version)
		p.BuildNumber = firstNonEmptyStr(p.BuildNumber, prep.BuildNumber)
		p.BundleID = prep.BundleID
		return p
	}
	if iosAdHocPath != "" {
		p := baseParams(model.KindIOSAdHoc)
		if resignRemote {
			p.FilePath = iosAdHocPath
			p.Resign = true
		} else {
			prep, err := signer.PrepareAdHocIPA(ctx, iosAdHocPath, iosOpts)
			if err != nil {
				fmt.Fprintf(stderr, "error preparing iOS Ad-Hoc: %v\n", err)
				return 1
			}
			p = fromPrepared(model.KindIOSAdHoc, prep)
		}
		uploads = append(uploads, p)
	}
	var troll UploadParams
	if iosTrollPath != "" {
		prep, err := signer.PrepareTrollStorePackage(ctx, iosTrollPath, iosOpts)
		if err != nil {
			fmt.Fprintf(stderr, "error preparing TrollStore package: %v\n", err)
			return 1
		}
		troll = fromPrepared(model.KindIOSTrollStore, prep)
	}
	if hasTF {
		p := baseParams(model.KindIOSTestFlight)
		p.ExternalURL = strings.TrimSpace(tfURL)
		p.TFStatus = "UPLOADED"
		if !skipUploadASC && iosTFPath != "" {
			prep, err := signer.UploadToTestFlight(ctx, iosTFPath, iosOpts)
			if err != nil {
				fmt.Fprintf(stderr, "upload TestFlight failed: %v\n", err)
				return 1
			}
			cleanups = append(cleanups, prep.Cleanup)
			p.AppName = firstNonEmptyStr(p.AppName, prep.AppName)
			p.Version = firstNonEmptyStr(p.Version, prep.Version)
			p.BuildNumber = firstNonEmptyStr(p.BuildNumber, prep.BuildNumber)
			p.BundleID = prep.BundleID
		} else if iosTFPath != "" {
			if info, err := artifact.ParseIPA(iosTFPath); err == nil {
				p.AppName = firstNonEmptyStr(p.AppName, info.AppName)
				p.Version = firstNonEmptyStr(p.Version, info.Version)
				p.BuildNumber = firstNonEmptyStr(p.BuildNumber, info.BuildNumber)
				p.BundleID = info.BundleID
			}
		}
		uploads = append(uploads, p)
	}
	if iosTrollPath != "" {
		uploads = append(uploads, troll)
	}
	if androidPath != "" {
		p := baseParams(model.KindAndroid)
		p.FilePath = androidPath
		uploads = append(uploads, p)
	}
	if webPath != "" {
		p := baseParams(model.KindWeb)
		p.SPAFallback = &spaFallback
		p.FilePath = webPath
		uploads = append(uploads, p)
	}

	grp, iosDirectURL, err := client.publishBundle(ctx, CreateGroupParams{
		App:     appSlug,
		AppName: appName,
		Version: version,
		Notes:   notes,
		TTL:     ttl,
	}, uploads, who != nil && who.Role == "admin")
	if err != nil {
		fmt.Fprintln(stderr, err)
		if !skipUploadASC && iosTFPath != "" {
			fmt.Fprintln(stderr, "The App Store Connect upload is separate and cannot be rolled back. Use --skip-asc-upload when retrying.")
		}
		return 1
	}

	savedHubQR, savedIOSQR := false, false
	if qrOutPath != "" {
		pngBytes, err := artifact.GenerateQRPNG(grp.URLs.GroupURL, 360)
		if err != nil {
			fmt.Fprintf(stderr, "warning: failed to generate hub QR png: %v\n", err)
		} else if err := writePrivateFileAtomic(qrOutPath, pngBytes); err != nil {
			fmt.Fprintf(stderr, "warning: failed to write %s: %v\n", qrOutPath, err)
		} else {
			savedHubQR = true
		}
	}
	if qrIOSOutPath != "" && iosDirectURL != "" {
		pngBytes, err := artifact.GenerateQRPNG(iosDirectURL, 360)
		if err != nil {
			fmt.Fprintf(stderr, "warning: failed to generate iOS QR png: %v\n", err)
		} else if err := writePrivateFileAtomic(qrIOSOutPath, pngBytes); err != nil {
			fmt.Fprintf(stderr, "warning: failed to write %s: %v\n", qrIOSOutPath, err)
		} else {
			savedIOSQR = true
		}
	}

	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(grp)
		return 0
	}

	fmt.Fprintf(stdout, "\nPublished Multi-OS Bundle %s (%d variants)\n", grp.AppName, len(grp.Releases))
	fmt.Fprintf(stdout, "  Group Token: %s\n", grp.Token)
	fmt.Fprintf(stdout, "  Routing Hub: %s\n", grp.URLs.GroupURL)
	fmt.Fprintf(stdout, "  Hub QR PNG:  %s\n", grp.URLs.QRPNGURL)
	for _, r := range grp.Releases {
		fmt.Fprintf(stdout, "  - %-15s landing=%s  install_qr=%s\n", r.Kind.Label(), r.URLs.LandingURL, r.URLs.QRInstallPNGURL)
	}
	if savedHubQR {
		fmt.Fprintf(stdout, "  Saved Hub QR: %s\n", qrOutPath)
	}
	if savedIOSQR {
		fmt.Fprintf(stdout, "  Saved iOS QR: %s\n", qrIOSOutPath)
	}
	if !noQR {
		if qrText, err := artifact.GenerateQRTerminal(grp.URLs.GroupURL); err == nil {
			fmt.Fprintf(stdout, "\n%s", qrText)
		}
	}
	return 0
}

// publishBundle only compensates releases this invocation confirmed creating.
// A timeout or invalid group response may follow a committed group, so those
// children must stay intact until an administrator checks the server.
func (c *Client) publishBundle(ctx context.Context, group CreateGroupParams, uploads []UploadParams, admin bool) (*model.ReleaseGroupResponse, string, error) {
	started := time.Now().UTC()
	var published []model.ReleaseResponse
	var iosDirectURL string
	for _, p := range uploads {
		res, err := c.CreateRelease(ctx, p)
		if err == nil {
			tok, ok := model.NormalizeToken(res.Token)
			if !ok || tok != res.Token || slices.Contains(group.Tokens, tok) || res.AppSlug != p.App || res.Kind != p.Kind {
				err = errors.New("invalid release response")
			}
		}
		if err != nil {
			return nil, "", c.bundleFailure(ctx, group.App, started, published, admin, p.Kind, err)
		}
		published = append(published, *res)
		group.Tokens = append(group.Tokens, res.Token)
		if iosDirectURL == "" && (p.Kind == model.KindIOSAdHoc || p.Kind == model.KindIOSTestFlight || p.Kind == model.KindIOSTrollStore) {
			iosDirectURL = res.URLs.InstallURL
		}
	}
	grp, err := c.CreateGroup(ctx, group)
	if err == nil {
		tok, ok := model.NormalizeToken(grp.Token)
		if !ok || tok != grp.Token || grp.AppSlug != group.App || grp.URLs.GroupURL == "" || !slices.Equal(grp.ReleaseTokens, group.Tokens) {
			err = errors.New("invalid group response")
		}
	}
	if err != nil {
		return nil, "", c.bundleFailure(ctx, group.App, started, published, admin, "", err)
	}
	return grp, iosDirectURL, nil
}

func (c *Client) bundleFailure(ctx context.Context, app string, started time.Time, published []model.ReleaseResponse, admin bool, failedKind model.Kind, cause error) error {
	var msg strings.Builder
	groupStep := failedKind == ""
	if groupStep {
		msg.WriteString("create group failed")
	} else {
		fmt.Fprintf(&msg, "publish %s failed", failedKind)
	}
	// Do not echo raw responses or transport errors: they can contain tokens,
	// links, or a DELETE path. Only explicit rejections rule out a commit.
	rejected := false
	var apiErr *publishHTTPError
	if errors.As(cause, &apiErr) {
		fmt.Fprintf(&msg, " (HTTP %d %s)", apiErr.status, http.StatusText(apiErr.status))
		// A redirect may have changed a successful POST to a failed GET.
		if apiErr.direct {
			switch apiErr.status {
			case 400, 401, 403, 404, 405, 413, 415, 422, 429:
				rejected = true
			case http.StatusInsufficientStorage:
				rejected = !groupStep
			}
		}
	}
	if !rejected {
		if groupStep {
			msg.WriteString(". Group creation outcome unknown. Check the admin console before retrying. No children were revoked.")
		} else {
			msg.WriteString(". This upload may have succeeded. Check the admin console before retrying.")
		}
	}
	fmt.Fprintf(&msg, "\nBundle app %s started %s, %d confirmed uploads.", app, started.Format(time.RFC3339), len(published))
	needsReview := !rejected
	if len(published) > 0 && !admin && (!groupStep || rejected) {
		msg.WriteString(" Automatic revocation requires a verified admin token.")
	}
	for _, rel := range published {
		// A short prefix is enough to correlate with an administrator's private list.
		fmt.Fprintf(&msg, "\n  %s %s… %s: ", rel.Kind, rel.Token[:6], rel.CreatedAt.UTC().Format(time.RFC3339))
		if !admin || (groupStep && !rejected) {
			msg.WriteString("left in place")
			needsReview = true
			continue
		}
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		outcome, err := c.RevokeRelease(cleanupCtx, rel.Token)
		cancel()
		switch {
		case err != nil || outcome.Token != rel.Token || !outcome.AccessRevoked:
			msg.WriteString("revocation unconfirmed")
			needsReview = true
		case !outcome.FilesDeleted || (outcome.MetadataCleared != nil && !*outcome.MetadataCleared) || outcome.CleanupError != "" || outcome.Status == "revoked_pending_cleanup":
			msg.WriteString("access revoked, cleanup pending (run GC)")
			needsReview = true
		default:
			msg.WriteString("access revoked and files deleted")
		}
	}
	if needsReview {
		fmt.Fprintf(&msg, "\nAsk an administrator to check 'droplane list --app %s --all --json' privately and revoke any unwanted releases.", app)
	}
	return errors.New(msg.String())
}
