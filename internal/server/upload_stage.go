package server

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/talisk/droplane/internal/artifact"
	"github.com/talisk/droplane/internal/model"
	"github.com/talisk/droplane/internal/signer"
)

// uploadStage belongs to one multipart request. The caller cleans up input and
// the staging directory, then publishes only after the platform checks succeed.
// A failed stage writes the HTTP error and returns false.
type uploadStage struct {
	input  string
	dir    string
	rel    *model.Release
	fields map[string]string
	quota  *quotaReservation
}

// discardTemp must succeed before any subsequent operation can reuse the
// reservation for this input or workspace. On failure keep it tracked until
// deferred cleanup retries removal and the reservation is released.
func (stage *uploadStage) discardTemp(path string, remove func(string) error) error {
	if err := remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	stage.quota.UntrackTemp("tmp/" + filepath.Base(path))
	return nil
}

func (s *Server) stageWeb(w http.ResponseWriter, r *http.Request, stage *uploadStage) bool {
	rel, fields, qRes := stage.rel, stage.fields, stage.quota
	webDir := filepath.Join(stage.dir, "web")
	// Reserve extracted bytes incrementally BEFORE each chunk is written to disk,
	// keeping rel.FileSize + extractedSoFar within MaxStorageBytes throughout peak co-existence.
	budget := &quotaStreamWriter{ctx: r.Context(), qRes: qRes, written: rel.FileSize}
	res, err := artifact.ExtractWebZipWithBudget(stage.input, webDir, s.cfg.MaxWebExtractSize, s.cfg.MaxWebFiles, budget.reserve)
	if err != nil {
		if errors.Is(err, errQuotaExceeded) || errors.Is(err, errQuotaUnavailable) {
			writeQuotaError(w, err, "extracted web bundle exceeds storage quota")
			return false
		}
		writeAPIError(w, http.StatusBadRequest, fmt.Sprintf("invalid web bundle: %v", err))
		return false
	}
	// Remove input zip now that extraction succeeded, then settle reservation to final extracted size.
	if err := stage.discardTemp(stage.input, os.Remove); err == nil {
		stage.input = ""
		_ = qRes.Adjust(r.Context(), res.TotalBytes)
	}
	spaFallback := fields["spa_fallback"] != "false" && fields["spa_fallback"] != "0"
	rel.FileName = firstNonEmpty(rel.FileName, "web.zip")
	rel.FileSize = res.TotalBytes
	rel.Meta.WebEntryFile = res.EntryFile
	rel.Meta.WebFileCount = res.FileCount
	rel.Meta.SPAFallback = spaFallback
	return true
}

func (s *Server) stageAndroid(w http.ResponseWriter, r *http.Request, stage *uploadStage) bool {
	rel, fields, qRes := stage.rel, stage.fields, stage.quota
	appSlug := rel.AppSlug
	apkInfo, err := artifact.ParseAPK(stage.input)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, fmt.Sprintf("invalid apk: %v", err))
		return false
	}
	if s.cfg.APKSignerBin != "" || s.cfg.APKRequireVerified || len(s.cfg.APKAllowedSignerSHA256) > 0 {
		sigRes, sigErr := artifact.VerifyAPKWithApksigner(r.Context(), stage.input, s.cfg.APKSignerBin, s.cfg.APKAllowedSignerSHA256)
		if sigErr != nil {
			if errors.Is(sigErr, artifact.ErrUntrustedAPKSigner) {
				writeAPIError(w, http.StatusForbidden, "apk publisher certificate is not authorized")
				return false
			}
			writeAPIError(w, http.StatusBadRequest, "apk signature verification failed")
			return false
		}
		apkInfo.SignVerified = true
		if len(sigRes.Schemes) > 0 {
			apkInfo.SignType = "verified (" + strings.Join(sigRes.Schemes, "+") + ")"
		} else {
			apkInfo.SignType = "verified"
		}
		if len(s.cfg.APKAllowedSignerSHA256) > 0 {
			apkInfo.SignDetail = "apksigner-verified-trusted:" + sigRes.SignerSHA256[:16]
		} else {
			apkInfo.SignDetail = "apksigner-verified:" + sigRes.SignerSHA256[:16]
		}
	}

	if fields["app_name"] == "" && apkInfo.AppName != "" {
		rel.AppName = apkInfo.AppName
	}
	// Always trust the actual parsed APK package name over caller-supplied bundle_id.
	rel.BundleID = firstNonEmpty(apkInfo.PackageName, fields["bundle_id"])
	rel.Version = firstNonEmpty(fields["version"], apkInfo.VersionName)
	rel.BuildNumber = firstNonEmpty(fields["build_number"], apkInfo.VersionCode)
	rel.Meta.MinOSVersion = apkInfo.MinSDK
	rel.Meta.TargetSDK = apkInfo.TargetSDK
	rel.Meta.SignType = apkInfo.SignType
	rel.Meta.SignVerified = apkInfo.SignVerified
	rel.Meta.SignDetail = apkInfo.SignDetail

	var iconBytes int64
	if len(apkInfo.IconPNG) > 0 {
		iconBytes = int64(len(apkInfo.IconPNG))
		if err := qRes.Adjust(r.Context(), rel.FileSize+iconBytes); err != nil {
			writeQuotaError(w, err, "storage quota exceeded; revoke old releases or run gc")
			return false
		}
		if err := os.WriteFile(filepath.Join(stage.dir, "icon.png"), apkInfo.IconPNG, 0o640); err == nil {
			rel.HasIcon = true
		}
	}
	rel.FileName = ensureExt(firstNonEmpty(rel.FileName, appSlug+".apk"), ".apk", false)
	if len(rel.FileName) > 255 {
		writeAPIError(w, http.StatusBadRequest, "upload filename including extension exceeds 255 bytes")
		return false
	}
	if err := moveFile(stage.input, filepath.Join(stage.dir, rel.FileName)); err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to store apk")
		return false
	}
	qRes.UntrackTemp("tmp/" + filepath.Base(stage.input))
	stage.input = ""
	return true
}

func (s *Server) stageIPA(w http.ResponseWriter, r *http.Request, stage *uploadStage, principal *tokenPrincipal, maxBytes int64) bool {
	rel, fields, qRes := stage.rel, stage.fields, stage.quota
	appSlug, uploadedSize := rel.AppSlug, rel.FileSize
	workingIPA := stage.input
	var (
		resigned         bool
		targetBundleID   string
		serverProvSHA256 string
	)
	// Optional server-side zsign re-signing for Ad-Hoc requires dedicated signing authorization
	// plus pre-resign & post-resign IPA validation and app/bundle/team/profile policy verification.
	if rel.Kind == model.KindIOSAdHoc && (fields["resign"] == "true" || fields["resign"] == "1") {
		if !principal.CanResign {
			writeAPIError(w, http.StatusForbidden, "token is not authorized for server-side resigning")
			return false
		}
		if !s.cfg.ZSign.Enabled() {
			writeAPIError(w, http.StatusBadRequest, "server-side zsign is not configured; sign locally or configure DROPLANE_ZSIGN_*")
			return false
		}
		preInfo, preErr := artifact.ParseIPA(stage.input)
		if preErr != nil {
			writeAPIError(w, http.StatusBadRequest, fmt.Sprintf("invalid ipa before resign: %v", preErr))
			return false
		}
		targetBundleID = firstNonEmpty(s.cfg.ZSign.BundleIDOverride, preInfo.BundleID)
		if !s.cfg.ZSign.AllowsAppBundle(appSlug, preInfo.BundleID) || !s.cfg.ZSign.AllowsAppBundle(appSlug, targetBundleID) {
			writeAPIError(w, http.StatusForbidden, "app or bundle_id is not authorized for server-side resigning")
			return false
		}
		profile, provErr := s.cfg.ZSign.CheckSigningMaterial(s.now())
		if provErr != nil {
			log.Printf("droplane zsign audit: status=rejected_signing_material principal=%s app=%s reason=%v", principal.TokenID, appSlug, provErr)
			writeAPIError(w, http.StatusForbidden, "server signing credentials or provisioning profile failed policy checks")
			return false
		}
		if !profile.AllowsBundleID(targetBundleID) {
			writeAPIError(w, http.StatusForbidden, "ipa bundle_id does not match server provisioning profile")
			return false
		}
		serverProvSHA256 = profile.SHA256

		// Measure exact uncompressed payload of inputIPA BEFORE spawning zsign so a compressed
		// IPA ZIP bomb cannot burst past MaxStorageBytes inside zsign's temporary unpack directory.
		maxUncompressedCap := maxBytes * 4
		if maxUncompressedCap <= 0 || maxUncompressedCap > (2<<30) {
			maxUncompressedCap = 2 << 30
		}
		if s.cfg.MaxStorageBytes > 0 && s.cfg.MaxStorageBytes < maxUncompressedCap {
			maxUncompressedCap = s.cfg.MaxStorageBytes
		}
		uncompressedInput, _, measErr := artifact.MeasureIPAZipUncompressed(stage.input, maxUncompressedCap)
		if measErr != nil {
			if errors.Is(measErr, artifact.ErrIPAUncompressedLimitExceeded) {
				writeAPIError(w, http.StatusInsufficientStorage, "ipa uncompressed payload exceeds storage quota")
				return false
			}
			writeAPIError(w, http.StatusBadRequest, fmt.Sprintf("invalid ipa archive before resign: %v", measErr))
			return false
		}

		// Pre-reserve peak co-existing disk occupancy (original IPA + unpacked input tree + hard-capped
		// zsign output & PEM scratch) BEFORE launching external zsign so total disk usage stays strictly
		// within MaxStorageBytes and MinFreeDiskBytes.
		preferredOutputCap := uploadedSize + (4 << 20)
		if preferredOutputCap > maxBytes {
			preferredOutputCap = maxBytes
		}
		minOutputCap := uploadedSize
		if minOutputCap < 64<<10 {
			minOutputCap = 64 << 10
		}
		if minOutputCap > preferredOutputCap {
			minOutputCap = preferredOutputCap
		}
		const (
			preferredWorkOverhead = int64(256 << 10)
			minWorkOverhead       = int64(16 << 10)
		)
		preferredTotal := uploadedSize + uncompressedInput + preferredOutputCap + preferredWorkOverhead
		minRequiredTotal := uploadedSize + uncompressedInput + minOutputCap + minWorkOverhead
		grantedTotal, grantErr := qRes.ReserveUpTo(r.Context(), preferredTotal, minRequiredTotal)
		if grantErr != nil {
			writeQuotaError(w, grantErr, "resigning ipa would exceed storage quota")
			return false
		}
		zsignTotalBudget := grantedTotal - uploadedSize
		zsignOutputCap := zsignTotalBudget - uncompressedInput - minWorkOverhead
		if zsignOutputCap > maxBytes {
			zsignOutputCap = maxBytes
		}
		if zsignOutputCap < minOutputCap {
			zsignOutputCap = minOutputCap
		}

		resignedPath := stage.input + ".resigned.ipa"
		qRes.TrackTemp("tmp/" + filepath.Base(resignedPath))
		// Register cleanup BEFORE invoking zsign so partial output on failure is always removed.
		defer func() {
			if resignedPath != "" {
				_ = os.Remove(resignedPath)
				qRes.UntrackTemp("tmp/" + filepath.Base(resignedPath))
			}
		}()

		zsignWorkDir, workErr := os.MkdirTemp(filepath.Join(s.cfg.DataDir, "tmp"), "zsign-*")
		if workErr != nil {
			writeAPIError(w, http.StatusInternalServerError, "failed to allocate signing workspace")
			return false
		}
		_ = os.Chmod(zsignWorkDir, 0o700)
		qRes.TrackTemp("tmp/" + filepath.Base(zsignWorkDir))
		defer func() {
			_ = os.RemoveAll(zsignWorkDir)
			qRes.UntrackTemp("tmp/" + filepath.Base(zsignWorkDir))
		}()

		runZCfg := s.cfg.ZSign
		runZCfg.MaxOutputBytes = zsignOutputCap
		runZCfg.MaxTotalWorkBytes = zsignTotalBudget
		runZCfg.TempBaseDir = filepath.Join(s.cfg.DataDir, "tmp")
		runZCfg.WorkDir = zsignWorkDir
		if err := signer.ResignWithZSign(r.Context(), runZCfg, stage.input, resignedPath); err != nil {
			if errors.Is(err, signer.ErrZSignOutputLimitExceeded) {
				log.Printf("droplane zsign audit: status=rejected_quota_exceeded principal=%s app=%s bundle_id=%s", principal.TokenID, appSlug, preInfo.BundleID)
				writeAPIError(w, http.StatusInsufficientStorage, "resigned ipa exceeded storage quota limit")
				return false
			}
			log.Printf("droplane zsign audit: status=failed principal=%s app=%s bundle_id=%s", principal.TokenID, appSlug, preInfo.BundleID)
			writeAPIError(w, http.StatusBadRequest, "server zsign failed")
			return false
		}
		// Remove signing work dir immediately once zsign finishes.
		if err := stage.discardTemp(zsignWorkDir, os.RemoveAll); err != nil {
			writeAPIError(w, http.StatusInternalServerError, "failed to clean up signing workspace")
			return false
		}

		sz, digest, statErr := fileSizeAndSHA256(resignedPath)
		if statErr != nil {
			writeAPIError(w, http.StatusInternalServerError, "failed to inspect resigned ipa")
			return false
		}
		if sz > maxBytes {
			writeAPIError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("resigned ipa exceeds max upload size (%s)", formatBytes(maxBytes)))
			return false
		}
		if err := qRes.Adjust(r.Context(), uploadedSize+sz); err != nil {
			writeQuotaError(w, err, "resigned ipa exceeds storage quota")
			return false
		}
		// Delete input IPA now that resigned output is complete, then settle reservation to resigned size.
		if err := stage.discardTemp(stage.input, os.Remove); err != nil {
			writeAPIError(w, http.StatusInternalServerError, "failed to remove original ipa")
			return false
		}
		stage.input = ""
		_ = qRes.Adjust(r.Context(), sz)
		workingIPA = resignedPath
		resigned = true
		rel.FileSize = sz
		rel.SHA256 = digest
	}

	ipaInfo, err := artifact.ParseIPA(workingIPA)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, fmt.Sprintf("invalid ipa/tipa: %v", err))
		return false
	}
	if resigned {
		// Post-resign defense-in-depth: strictly verify output bundle ID equals the authorized target,
		// output embeds the EXACT server provisioning profile and code signature, satisfies policy,
		// AND cryptographically verify the Mach-O LC_CODE_SIGNATURE (CodeDirectory, signed entitlements
		// per Apple QA1879, and CMS signature against the configured server signing certificate).
		if ipaInfo.BundleID != targetBundleID {
			log.Printf("droplane zsign audit: status=rejected_bundle_mismatch principal=%s app=%s want=%s got=%s", principal.TokenID, appSlug, targetBundleID, ipaInfo.BundleID)
			writeAPIError(w, http.StatusForbidden, "resigned ipa bundle_id does not match authorized target")
			return false
		}
		if !ipaInfo.ProvisionValid || ipaInfo.ProvisionExpiresAt == nil || !s.now().Before(*ipaInfo.ProvisionExpiresAt) ||
			subtle.ConstantTimeCompare([]byte(ipaInfo.ProvisionSHA256), []byte(serverProvSHA256)) != 1 || !ipaInfo.HasCodeSignature {
			log.Printf("droplane zsign audit: status=rejected_profile_mismatch principal=%s app=%s bundle_id=%s", principal.TokenID, appSlug, ipaInfo.BundleID)
			writeAPIError(w, http.StatusForbidden, "resigned ipa does not contain expected server provisioning profile and signature")
			return false
		}
		if !s.cfg.ZSign.AllowsAppBundle(appSlug, ipaInfo.BundleID) {
			writeAPIError(w, http.StatusForbidden, "resigned ipa bundle_id violates signing policy")
			return false
		}
		// Pre-reserve and track verification scratch workspace inside DataDir/tmp before running OpenSSL CMS verify.
		grantedVerifyTotal, verifyGrantErr := qRes.ReserveUpTo(r.Context(), rel.FileSize+(2<<20), rel.FileSize+(64<<10))
		if verifyGrantErr != nil {
			writeQuotaError(w, verifyGrantErr, "verifying resigned ipa would exceed storage quota")
			return false
		}
		verifyBudget := grantedVerifyTotal - rel.FileSize
		verifyWorkDir, vwErr := os.MkdirTemp(filepath.Join(s.cfg.DataDir, "tmp"), "csverify-*")
		if vwErr != nil {
			writeAPIError(w, http.StatusInternalServerError, "failed to allocate verification workspace")
			return false
		}
		_ = os.Chmod(verifyWorkDir, 0o700)
		qRes.TrackTemp("tmp/" + filepath.Base(verifyWorkDir))
		defer func() {
			_ = os.RemoveAll(verifyWorkDir)
			qRes.UntrackTemp("tmp/" + filepath.Base(verifyWorkDir))
		}()

		verifyZCfg := s.cfg.ZSign
		verifyZCfg.TempBaseDir = filepath.Join(s.cfg.DataDir, "tmp")
		verifyZCfg.WorkDir = verifyWorkDir
		verifyZCfg.MaxVerifyWorkBytes = verifyBudget
		if err := signer.VerifyResignedIPASignature(r.Context(), verifyZCfg, workingIPA, targetBundleID); err != nil {
			log.Printf("droplane zsign audit: status=rejected_signature_invalid principal=%s app=%s bundle_id=%s", principal.TokenID, appSlug, ipaInfo.BundleID)
			writeAPIError(w, http.StatusForbidden, "resigned ipa failed cryptographic code signature verification")
			return false
		}
		if err := stage.discardTemp(verifyWorkDir, os.RemoveAll); err != nil {
			writeAPIError(w, http.StatusInternalServerError, "failed to clean up verification workspace")
			return false
		}
		_ = qRes.Adjust(r.Context(), rel.FileSize)
		ipaInfo.SignVerified = true
		ipaInfo.SignDetail = "server-resign-codesign-verified"
		log.Printf("droplane zsign audit: status=ok principal=%s app=%s bundle_id=%s", principal.TokenID, appSlug, ipaInfo.BundleID)
	}
	if fields["app_name"] == "" && ipaInfo.AppName != "" {
		rel.AppName = ipaInfo.AppName
	}
	// Always trust actual parsed IPA CFBundleIdentifier over caller-supplied bundle_id.
	rel.BundleID = firstNonEmpty(ipaInfo.BundleID, fields["bundle_id"])
	rel.Version = firstNonEmpty(fields["version"], ipaInfo.Version)
	rel.BuildNumber = firstNonEmpty(fields["build_number"], ipaInfo.BuildNumber)
	rel.Meta.MinOSVersion = ipaInfo.MinOSVersion
	rel.Meta.SignType = ipaInfo.SignType
	rel.Meta.SignVerified = ipaInfo.SignVerified
	rel.Meta.SignDetail = ipaInfo.SignDetail
	rel.Meta.TeamName = ipaInfo.TeamName
	rel.Meta.ProfileName = ipaInfo.ProfileName
	rel.Meta.ProvisionExpiresAt = ipaInfo.ProvisionExpiresAt
	rel.Meta.ProvisionedDeviceCount = ipaInfo.ProvisionedDeviceCount
	rel.Meta.ProvisionedDeviceSuffixes = ipaInfo.ProvisionedDeviceSuffixes
	if rel.Kind == model.KindIOSTrollStore && (rel.Meta.SignType == "" || rel.Meta.SignType == "unsigned") {
		rel.Meta.SignType = "trollstore"
	}
	if len(ipaInfo.IconPNG) > 0 {
		if err := qRes.Adjust(r.Context(), rel.FileSize+int64(len(ipaInfo.IconPNG))); err != nil {
			writeQuotaError(w, err, "storage quota exceeded; revoke old releases or run gc")
			return false
		}
		if err := os.WriteFile(filepath.Join(stage.dir, "icon.png"), ipaInfo.IconPNG, 0o640); err == nil {
			rel.HasIcon = true
		}
	}

	defaultExt := ".ipa"
	if rel.Kind == model.KindIOSTrollStore && strings.HasSuffix(strings.ToLower(rel.FileName), ".tipa") {
		defaultExt = ".tipa"
	}
	rel.FileName = ensureExt(firstNonEmpty(rel.FileName, appSlug+defaultExt), defaultExt, true)
	if len(rel.FileName) > 255 {
		writeAPIError(w, http.StatusBadRequest, "upload filename including extension exceeds 255 bytes")
		return false
	}
	if err := moveFile(workingIPA, filepath.Join(stage.dir, rel.FileName)); err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to store ipa")
		return false
	}
	qRes.UntrackTemp("tmp/" + filepath.Base(workingIPA))
	if workingIPA == stage.input {
		stage.input = ""
	}
	return true
}
