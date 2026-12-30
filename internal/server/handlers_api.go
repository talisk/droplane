package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/talisk/droplane/internal/artifact"
	"github.com/talisk/droplane/internal/model"
	"github.com/talisk/droplane/internal/signer"
	"github.com/talisk/droplane/internal/store"
)

const (
	maxMultipartParts          = 64
	maxMultipartFieldBytes     = 64 << 10  // 64 KiB per non-file form field
	maxMultipartTotalFieldSize = 256 << 10 // 256 KiB total across all non-file form fields
	maxMultipartOverheadBytes  = 4 << 20   // 4 MiB framing + fields above MaxUploadBytes
)

type jsonCreateRequest struct {
	App         string     `json:"app"`
	AppName     string     `json:"app_name"`
	Kind        model.Kind `json:"kind"`
	Version     string     `json:"version"`
	BuildNumber string     `json:"build_number"`
	BundleID    string     `json:"bundle_id"`
	Channel     string     `json:"channel"`
	Notes       string     `json:"notes"`
	CommitSHA   string     `json:"commit_sha"`
	Branch      string     `json:"branch"`
	ExternalURL string     `json:"external_url"`
	TFStatus    string     `json:"tf_status"`
	TTL         string     `json:"ttl"`
	Silent      bool       `json:"silent"`
}

type createGroupRequest struct {
	App     string   `json:"app"`
	AppName string   `json:"app_name"`
	Version string   `json:"version"`
	Notes   string   `json:"notes"`
	TTL     string   `json:"ttl"`
	Tokens  []string `json:"tokens"`
	Silent  bool     `json:"silent"`
}

func ownerScopeForRetention(p *tokenPrincipal) string {
	if p == nil {
		return ""
	}
	// Always partition automatic upload-triggered retention by the uploader's TokenID
	// (including admin uploads) so publishing to an app never silently evicts another owner's releases.
	return p.TokenID
}

func (s *Server) handleAPIWhoAmI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	principal, ok := s.authenticateAPI(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	var allowedApps []string
	if len(principal.AllowedApps) > 0 {
		allowedApps = make([]string, 0, len(principal.AllowedApps))
		for app := range principal.AllowedApps {
			allowedApps = append(allowedApps, app)
		}
		sort.Strings(allowedApps)
	}
	resp := map[string]any{
		"authenticated":    true,
		"role":             principal.Role,
		"can_resign":       principal.CanResign,
		"allow_trollstore": s.cfg.trollStoreAllowed(),
	}
	if len(allowedApps) > 0 {
		resp["allowed_apps"] = allowedApps
	}
	writeJSON(w, http.StatusOK, resp)
}

// Apply the publication policy to new releases and groups only. Existing links
// keep their normal expiry and revocation semantics.
func (s *Server) rejectDisabledKind(w http.ResponseWriter, kind model.Kind) bool {
	if kind == model.KindIOSTrollStore && !s.cfg.trollStoreAllowed() {
		writeAPIError(w, http.StatusForbidden, "ios-trollstore publishing is disabled on this server")
		return true
	}
	return false
}

func (s *Server) handleAPICreateRelease(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.authenticateAPI(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	ct := r.Header.Get("Content-Type")
	mediaType, _, _ := mime.ParseMediaType(ct)

	if mediaType == "application/json" {
		s.handleAPICreateJSON(w, r, principal)
		return
	}
	if strings.HasPrefix(mediaType, "multipart/") {
		s.handleAPICreateMultipart(w, r, principal)
		return
	}
	writeAPIError(w, http.StatusUnsupportedMediaType, "expected multipart/form-data or application/json")
}

func (s *Server) handleAPICreateJSON(w http.ResponseWriter, r *http.Request, principal *tokenPrincipal) {
	var req jsonCreateRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid json payload")
		return
	}
	if s.rejectDisabledKind(w, model.Kind(strings.ToLower(strings.TrimSpace(string(req.Kind))))) {
		return
	}
	if req.Kind != model.KindIOSTestFlight {
		writeAPIError(w, http.StatusBadRequest, "json creation is only supported for ios-testflight; upload files with multipart/form-data")
		return
	}
	if err := model.ValidateTestFlightURL(req.ExternalURL); err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	appSlug, err := model.NormalizeSlug(req.App)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !principal.AllowsApp(appSlug) {
		writeAPIError(w, http.StatusForbidden, "token is not authorized for this app")
		return
	}
	expiresAt, err := s.resolveExpiresAt(req.TTL)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	token, err := model.GenerateToken()
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to generate token")
		return
	}
	appName := strings.TrimSpace(req.AppName)
	if appName == "" {
		appName = appSlug
	}
	channel := strings.TrimSpace(req.Channel)
	if channel == "" {
		channel = "testflight"
	}

	rel := &model.Release{
		Token:       token,
		OwnerID:     principal.TokenID,
		AppSlug:     appSlug,
		AppName:     appName,
		Kind:        model.KindIOSTestFlight,
		Version:     strings.TrimSpace(req.Version),
		BuildNumber: strings.TrimSpace(req.BuildNumber),
		BundleID:    strings.TrimSpace(req.BundleID),
		Channel:     channel,
		Notes:       strings.TrimSpace(req.Notes),
		CommitSHA:   strings.TrimSpace(req.CommitSHA),
		Branch:      strings.TrimSpace(req.Branch),
		ExternalURL: strings.TrimSpace(req.ExternalURL),
		Meta: model.ReleaseMeta{
			SignType: "testflight",
			TFStatus: strings.TrimSpace(req.TFStatus),
		},
		CreatedAt: s.now(),
		ExpiresAt: expiresAt,
	}
	if err := s.store.Create(r.Context(), rel); err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to persist release")
		return
	}
	s.enforcePerAppLimit(r.Context(), rel.AppSlug, rel.Kind, ownerScopeForRetention(principal))
	resp := s.buildResponse(rel)
	if !req.Silent {
		s.dispatchNotification(resp)
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (s *Server) acquireUploadSlot(ctx context.Context) (func(), bool) {
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case s.uploadSem <- struct{}{}:
		return func() { <-s.uploadSem }, true
	case <-ctx.Done():
		return nil, false
	case <-timer.C:
		return nil, false
	}
}

func writeQuotaError(w http.ResponseWriter, err error, exceededMsg string) {
	if errors.Is(err, errQuotaUnavailable) {
		writeAPIError(w, http.StatusServiceUnavailable, "storage quota check temporarily unavailable")
		return
	}
	writeAPIError(w, http.StatusInsufficientStorage, exceededMsg)
}

func (s *Server) handleAPICreateMultipart(w http.ResponseWriter, r *http.Request, principal *tokenPrincipal) {
	releaseSlot, ok := s.acquireUploadSlot(r.Context())
	if !ok {
		w.Header().Set("Retry-After", "5")
		writeAPIError(w, http.StatusServiceUnavailable, "server busy processing concurrent uploads; retry shortly")
		return
	}
	defer releaseSlot()

	maxBytes := s.cfg.MaxUploadBytes
	if maxBytes <= 0 {
		maxBytes = 512 << 20
	}

	// Enforce an overall HTTP body cap to bound framing and non-file parts.
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes+maxMultipartOverheadBytes)

	// Pre-reserve storage quota before accepting upload bytes to disk.
	var initialReserve int64
	if r.ContentLength > 0 {
		initialReserve = r.ContentLength
		if initialReserve > maxBytes {
			initialReserve = maxBytes
		}
	}
	qRes, qErr := s.reserveQuota(r.Context(), initialReserve)
	if qErr != nil {
		writeQuotaError(w, qErr, "storage quota exceeded; revoke old releases or run gc")
		return
	}
	defer qRes.Release()

	// Stream multipart parts directly to disk without buffering large binaries in RAM.
	mr, err := r.MultipartReader()
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid multipart request")
		return
	}

	fields := make(map[string]string)
	var (
		tmpPath         string
		origFileName    string
		uploadedSize    int64
		fileSHA256      string
		partCount       int
		totalFieldBytes int64
	)
	defer func() {
		if tmpPath != "" {
			_ = os.Remove(tmpPath)
			qRes.UntrackTemp("tmp/" + filepath.Base(tmpPath))
		}
	}()

	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				writeAPIError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("request exceeds max upload size (%s)", formatBytes(maxBytes)))
				return
			}
			writeAPIError(w, http.StatusBadRequest, "invalid multipart stream")
			return
		}
		partCount++
		if partCount > maxMultipartParts {
			_ = part.Close()
			writeAPIError(w, http.StatusBadRequest, fmt.Sprintf("too many multipart fields (max %d)", maxMultipartParts))
			return
		}

		name := part.FormName()
		if name == "file" {
			if tmpPath != "" {
				_ = part.Close()
				writeAPIError(w, http.StatusBadRequest, "multiple file fields are not allowed")
				return
			}
			origFileName = sanitizeFileName(part.FileName())
			tmpFile, err := os.CreateTemp(filepath.Join(s.cfg.DataDir, "tmp"), "upload-*")
			if err != nil {
				_ = part.Close()
				writeAPIError(w, http.StatusInternalServerError, "failed to allocate temp file")
				return
			}
			tmpPath = tmpFile.Name()
			qRes.TrackTemp("tmp/" + filepath.Base(tmpPath))
			hasher := sha256.New()
			// Reserve storage quota incrementally BEFORE bytes reach disk so even unknown-length
			// chunked / io.Pipe uploads cannot exceed MaxStorageBytes during streaming.
			qWriter := &quotaStreamWriter{
				ctx:       r.Context(),
				qRes:      qRes,
				chunkStep: 256 << 10,
			}
			n, copyErr := io.Copy(io.MultiWriter(qWriter, tmpFile, hasher), io.LimitReader(part, maxBytes+1))
			closeErr := tmpFile.Close()
			_ = part.Close()
			if copyErr != nil {
				if errors.Is(copyErr, errQuotaExceeded) || errors.Is(copyErr, errQuotaUnavailable) {
					writeQuotaError(w, copyErr, "storage quota exceeded; revoke old releases or run gc")
					return
				}
				var maxErr *http.MaxBytesError
				if errors.As(copyErr, &maxErr) {
					writeAPIError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("artifact exceeds max upload size (%s)", formatBytes(maxBytes)))
					return
				}
				writeAPIError(w, http.StatusInternalServerError, "failed while saving uploaded artifact")
				return
			}
			if closeErr != nil {
				writeAPIError(w, http.StatusInternalServerError, "failed while saving uploaded artifact")
				return
			}
			if n > maxBytes {
				writeAPIError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("artifact exceeds max upload size (%s)", formatBytes(maxBytes)))
				return
			}
			uploadedSize = n
			fileSHA256 = hex.EncodeToString(hasher.Sum(nil))
		} else {
			val, err := io.ReadAll(io.LimitReader(part, maxMultipartFieldBytes+1))
			_ = part.Close()
			if err != nil {
				var maxErr *http.MaxBytesError
				if errors.As(err, &maxErr) {
					writeAPIError(w, http.StatusRequestEntityTooLarge, "request exceeds maximum size")
					return
				}
				writeAPIError(w, http.StatusBadRequest, "failed to read form field")
				return
			}
			if int64(len(val)) > maxMultipartFieldBytes {
				writeAPIError(w, http.StatusBadRequest, fmt.Sprintf("form field %q exceeds size limit", name))
				return
			}
			totalFieldBytes += int64(len(val))
			if totalFieldBytes > maxMultipartTotalFieldSize {
				writeAPIError(w, http.StatusRequestEntityTooLarge, "total form field metadata exceeds size limit")
				return
			}
			fields[name] = strings.TrimSpace(string(val))
			if name == "kind" {
				fields[name] = strings.ToLower(fields[name])
				if s.rejectDisabledKind(w, model.Kind(fields[name])) {
					return
				}
			}
		}
	}

	kind := model.Kind(fields["kind"])
	if !model.ValidKind(kind) {
		writeAPIError(w, http.StatusBadRequest, "invalid or missing kind (expected: web, android, ios-adhoc, ios-trollstore, ios-testflight)")
		return
	}

	appSlug, err := model.NormalizeSlug(fields["app"])
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !principal.AllowsApp(appSlug) {
		writeAPIError(w, http.StatusForbidden, "token is not authorized for this app")
		return
	}
	expiresAt, err := s.resolveExpiresAt(fields["ttl"])
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}

	if kind == model.KindIOSTestFlight {
		extURL := fields["external_url"]
		if err := model.ValidateTestFlightURL(extURL); err != nil {
			writeAPIError(w, http.StatusBadRequest, err.Error())
			return
		}
		token, err := model.GenerateToken()
		if err != nil {
			writeAPIError(w, http.StatusInternalServerError, "failed to generate token")
			return
		}
		appName := firstNonEmpty(fields["app_name"], appSlug)
		rel := &model.Release{
			Token:       token,
			OwnerID:     principal.TokenID,
			AppSlug:     appSlug,
			AppName:     appName,
			Kind:        kind,
			Version:     fields["version"],
			BuildNumber: fields["build_number"],
			BundleID:    fields["bundle_id"],
			Channel:     firstNonEmpty(fields["channel"], "testflight"),
			Notes:       fields["notes"],
			CommitSHA:   fields["commit_sha"],
			Branch:      fields["branch"],
			ExternalURL: strings.TrimSpace(extURL),
			Meta: model.ReleaseMeta{
				SignType: "testflight",
				TFStatus: fields["tf_status"],
			},
			CreatedAt: s.now(),
			ExpiresAt: expiresAt,
		}
		if err := s.store.Create(r.Context(), rel); err != nil {
			writeAPIError(w, http.StatusInternalServerError, "failed to persist release")
			return
		}
		s.enforcePerAppLimit(r.Context(), rel.AppSlug, rel.Kind, ownerScopeForRetention(principal))
		resp := s.buildResponse(rel)
		if fields["silent"] != "true" && fields["silent"] != "1" {
			s.dispatchNotification(resp)
		}
		writeJSON(w, http.StatusCreated, resp)
		return
	}

	if tmpPath == "" || uploadedSize == 0 {
		writeAPIError(w, http.StatusBadRequest, "artifact file is required")
		return
	}

	// Settle quota reservation to actual uploaded bytes before extraction/parsing.
	if err := qRes.Adjust(r.Context(), uploadedSize); err != nil {
		writeQuotaError(w, err, "storage quota exceeded; revoke old releases or run gc")
		return
	}

	token, err := model.GenerateToken()
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to generate token")
		return
	}

	// Stage outside artifacts/ and register token as in-flight so concurrent GC never deletes it.
	s.markInflight(token)
	defer s.unmarkInflight(token)

	stageDir := s.stagingDir(token)
	artDir := s.artifactDir(token)
	qRes.TrackTemp("staging/" + token)
	if err := os.MkdirAll(stageDir, 0o750); err != nil {
		qRes.UntrackTemp("staging/" + token)
		writeAPIError(w, http.StatusInternalServerError, "failed to create staging directory")
		return
	}
	committed := false
	movedToArt := false
	defer func() {
		if !committed {
			_ = os.RemoveAll(stageDir)
			qRes.UntrackTemp("staging/" + token)
			if movedToArt {
				_ = os.RemoveAll(artDir)
			}
		}
	}()

	rel := &model.Release{
		Token:       token,
		OwnerID:     principal.TokenID,
		AppSlug:     appSlug,
		AppName:     firstNonEmpty(fields["app_name"], appSlug),
		Kind:        kind,
		Version:     fields["version"],
		BuildNumber: fields["build_number"],
		BundleID:    fields["bundle_id"],
		Channel:     firstNonEmpty(fields["channel"], defaultChannel(kind)),
		Notes:       fields["notes"],
		CommitSHA:   fields["commit_sha"],
		Branch:      fields["branch"],
		FileName:    origFileName,
		FileSize:    uploadedSize,
		SHA256:      fileSHA256,
		CreatedAt:   s.now(),
		ExpiresAt:   expiresAt,
	}

	switch kind {
	case model.KindWeb:
		webDir := filepath.Join(stageDir, "web")
		// Reserve extracted bytes incrementally BEFORE each chunk is written to disk,
		// keeping uploadedSize + extractedSoFar within MaxStorageBytes throughout peak co-existence.
		var extractedSoFar int64
		res, err := artifact.ExtractWebZipWithBudget(tmpPath, webDir, s.cfg.MaxWebExtractSize, s.cfg.MaxWebFiles, func(delta int64) error {
			extractedSoFar += delta
			return qRes.Adjust(r.Context(), uploadedSize+extractedSoFar)
		})
		if err != nil {
			if errors.Is(err, errQuotaExceeded) || errors.Is(err, errQuotaUnavailable) {
				writeQuotaError(w, err, "extracted web bundle exceeds storage quota")
				return
			}
			writeAPIError(w, http.StatusBadRequest, fmt.Sprintf("invalid web bundle: %v", err))
			return
		}
		// Remove input zip now that extraction succeeded, then settle reservation to final extracted size.
		if rmErr := os.Remove(tmpPath); rmErr == nil || os.IsNotExist(rmErr) {
			qRes.UntrackTemp("tmp/" + filepath.Base(tmpPath))
			tmpPath = ""
			_ = qRes.Adjust(r.Context(), res.TotalBytes)
		}
		spaFallback := fields["spa_fallback"] != "false" && fields["spa_fallback"] != "0"
		rel.FileName = firstNonEmpty(origFileName, "web.zip")
		rel.FileSize = res.TotalBytes
		rel.Meta.WebEntryFile = res.EntryFile
		rel.Meta.WebFileCount = res.FileCount
		rel.Meta.SPAFallback = spaFallback

	case model.KindAndroid:
		apkInfo, err := artifact.ParseAPK(tmpPath)
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, fmt.Sprintf("invalid apk: %v", err))
			return
		}
		if s.cfg.APKSignerBin != "" || s.cfg.APKRequireVerified || len(s.cfg.APKAllowedSignerSHA256) > 0 {
			sigRes, sigErr := artifact.VerifyAPKWithApksigner(r.Context(), tmpPath, s.cfg.APKSignerBin, s.cfg.APKAllowedSignerSHA256)
			if sigErr != nil {
				if errors.Is(sigErr, artifact.ErrUntrustedAPKSigner) {
					writeAPIError(w, http.StatusForbidden, "apk publisher certificate is not authorized")
					return
				}
				writeAPIError(w, http.StatusBadRequest, "apk signature verification failed")
				return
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
			if err := qRes.Adjust(r.Context(), uploadedSize+iconBytes); err != nil {
				writeQuotaError(w, err, "storage quota exceeded; revoke old releases or run gc")
				return
			}
			if err := os.WriteFile(filepath.Join(stageDir, "icon.png"), apkInfo.IconPNG, 0o640); err == nil {
				rel.HasIcon = true
			}
		}
		rel.FileName = ensureExt(firstNonEmpty(origFileName, appSlug+".apk"), ".apk", false)
		if err := moveFile(tmpPath, filepath.Join(stageDir, rel.FileName)); err != nil {
			writeAPIError(w, http.StatusInternalServerError, "failed to store apk")
			return
		}
		qRes.UntrackTemp("tmp/" + filepath.Base(tmpPath))
		tmpPath = ""

	case model.KindIOSAdHoc, model.KindIOSTrollStore:
		workingIPA := tmpPath
		var (
			resigned         bool
			targetBundleID   string
			serverProvSHA256 string
		)
		// Optional server-side zsign re-signing for Ad-Hoc requires dedicated signing authorization
		// plus pre-resign & post-resign IPA validation and app/bundle/team/profile policy verification.
		if kind == model.KindIOSAdHoc && (fields["resign"] == "true" || fields["resign"] == "1") {
			if !principal.CanResign {
				writeAPIError(w, http.StatusForbidden, "token is not authorized for server-side resigning")
				return
			}
			if !s.cfg.ZSign.Enabled() {
				writeAPIError(w, http.StatusBadRequest, "server-side zsign is not configured; sign locally or configure DROPLANE_ZSIGN_*")
				return
			}
			preInfo, preErr := artifact.ParseIPA(tmpPath)
			if preErr != nil {
				writeAPIError(w, http.StatusBadRequest, fmt.Sprintf("invalid ipa before resign: %v", preErr))
				return
			}
			targetBundleID = firstNonEmpty(s.cfg.ZSign.BundleIDOverride, preInfo.BundleID)
			if !s.cfg.ZSign.AllowsAppBundle(appSlug, preInfo.BundleID) || !s.cfg.ZSign.AllowsAppBundle(appSlug, targetBundleID) {
				writeAPIError(w, http.StatusForbidden, "app or bundle_id is not authorized for server-side resigning")
				return
			}
			profile, provErr := s.cfg.ZSign.CheckSigningMaterial(s.now())
			if provErr != nil {
				log.Printf("droplane zsign audit: status=rejected_signing_material principal=%s app=%s reason=%v", principal.TokenID, appSlug, provErr)
				writeAPIError(w, http.StatusForbidden, "server signing credentials or provisioning profile failed policy checks")
				return
			}
			if !profile.AllowsBundleID(targetBundleID) {
				writeAPIError(w, http.StatusForbidden, "ipa bundle_id does not match server provisioning profile")
				return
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
			uncompressedInput, _, measErr := artifact.MeasureIPAZipUncompressed(tmpPath, maxUncompressedCap)
			if measErr != nil {
				if errors.Is(measErr, artifact.ErrIPAUncompressedLimitExceeded) {
					writeAPIError(w, http.StatusInsufficientStorage, "ipa uncompressed payload exceeds storage quota")
					return
				}
				writeAPIError(w, http.StatusBadRequest, fmt.Sprintf("invalid ipa archive before resign: %v", measErr))
				return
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
				return
			}
			zsignTotalBudget := grantedTotal - uploadedSize
			zsignOutputCap := zsignTotalBudget - uncompressedInput - minWorkOverhead
			if zsignOutputCap > maxBytes {
				zsignOutputCap = maxBytes
			}
			if zsignOutputCap < minOutputCap {
				zsignOutputCap = minOutputCap
			}

			resignedPath := tmpPath + ".resigned.ipa"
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
				return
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
			if err := signer.ResignWithZSign(r.Context(), runZCfg, tmpPath, resignedPath); err != nil {
				if errors.Is(err, signer.ErrZSignOutputLimitExceeded) {
					log.Printf("droplane zsign audit: status=rejected_quota_exceeded principal=%s app=%s bundle_id=%s", principal.TokenID, appSlug, preInfo.BundleID)
					writeAPIError(w, http.StatusInsufficientStorage, "resigned ipa exceeded storage quota limit")
					return
				}
				log.Printf("droplane zsign audit: status=failed principal=%s app=%s bundle_id=%s", principal.TokenID, appSlug, preInfo.BundleID)
				writeAPIError(w, http.StatusBadRequest, "server zsign failed")
				return
			}
			// Remove signing work dir immediately once zsign finishes.
			_ = os.RemoveAll(zsignWorkDir)
			qRes.UntrackTemp("tmp/" + filepath.Base(zsignWorkDir))

			sz, digest, statErr := fileSizeAndSHA256(resignedPath)
			if statErr != nil {
				writeAPIError(w, http.StatusInternalServerError, "failed to inspect resigned ipa")
				return
			}
			if sz > maxBytes {
				writeAPIError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("resigned ipa exceeds max upload size (%s)", formatBytes(maxBytes)))
				return
			}
			if err := qRes.Adjust(r.Context(), uploadedSize+sz); err != nil {
				writeQuotaError(w, err, "resigned ipa exceeds storage quota")
				return
			}
			// Delete input IPA now that resigned output is complete, then settle reservation to resigned size.
			if rmErr := os.Remove(tmpPath); rmErr == nil || os.IsNotExist(rmErr) {
				qRes.UntrackTemp("tmp/" + filepath.Base(tmpPath))
				tmpPath = ""
				_ = qRes.Adjust(r.Context(), sz)
			}
			workingIPA = resignedPath
			resigned = true
			rel.FileSize = sz
			rel.SHA256 = digest
		}

		ipaInfo, err := artifact.ParseIPA(workingIPA)
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, fmt.Sprintf("invalid ipa/tipa: %v", err))
			return
		}
		if resigned {
			// Post-resign defense-in-depth: strictly verify output bundle ID equals the authorized target,
			// output embeds the EXACT server provisioning profile and code signature, satisfies policy,
			// AND cryptographically verify the Mach-O LC_CODE_SIGNATURE (CodeDirectory, signed entitlements
			// per Apple QA1879, and CMS signature against the configured server signing certificate).
			if ipaInfo.BundleID != targetBundleID {
				log.Printf("droplane zsign audit: status=rejected_bundle_mismatch principal=%s app=%s want=%s got=%s", principal.TokenID, appSlug, targetBundleID, ipaInfo.BundleID)
				writeAPIError(w, http.StatusForbidden, "resigned ipa bundle_id does not match authorized target")
				return
			}
			if !ipaInfo.ProvisionValid || ipaInfo.ProvisionExpiresAt == nil || !s.now().Before(*ipaInfo.ProvisionExpiresAt) ||
				subtle.ConstantTimeCompare([]byte(ipaInfo.ProvisionSHA256), []byte(serverProvSHA256)) != 1 || !ipaInfo.HasCodeSignature {
				log.Printf("droplane zsign audit: status=rejected_profile_mismatch principal=%s app=%s bundle_id=%s", principal.TokenID, appSlug, ipaInfo.BundleID)
				writeAPIError(w, http.StatusForbidden, "resigned ipa does not contain expected server provisioning profile and signature")
				return
			}
			if !s.cfg.ZSign.AllowsAppBundle(appSlug, ipaInfo.BundleID) {
				writeAPIError(w, http.StatusForbidden, "resigned ipa bundle_id violates signing policy")
				return
			}
			// Pre-reserve and track verification scratch workspace inside DataDir/tmp before running OpenSSL CMS verify.
			grantedVerifyTotal, verifyGrantErr := qRes.ReserveUpTo(r.Context(), rel.FileSize+(2<<20), rel.FileSize+(64<<10))
			if verifyGrantErr != nil {
				writeQuotaError(w, verifyGrantErr, "verifying resigned ipa would exceed storage quota")
				return
			}
			verifyBudget := grantedVerifyTotal - rel.FileSize
			verifyWorkDir, vwErr := os.MkdirTemp(filepath.Join(s.cfg.DataDir, "tmp"), "csverify-*")
			if vwErr != nil {
				writeAPIError(w, http.StatusInternalServerError, "failed to allocate verification workspace")
				return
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
				return
			}
			_ = os.RemoveAll(verifyWorkDir)
			qRes.UntrackTemp("tmp/" + filepath.Base(verifyWorkDir))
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
		if kind == model.KindIOSTrollStore && (rel.Meta.SignType == "" || rel.Meta.SignType == "unsigned") {
			rel.Meta.SignType = "trollstore"
		}
		if len(ipaInfo.IconPNG) > 0 {
			if err := qRes.Adjust(r.Context(), rel.FileSize+int64(len(ipaInfo.IconPNG))); err != nil {
				writeQuotaError(w, err, "storage quota exceeded; revoke old releases or run gc")
				return
			}
			if err := os.WriteFile(filepath.Join(stageDir, "icon.png"), ipaInfo.IconPNG, 0o640); err == nil {
				rel.HasIcon = true
			}
		}

		defaultExt := ".ipa"
		if kind == model.KindIOSTrollStore && strings.HasSuffix(strings.ToLower(origFileName), ".tipa") {
			defaultExt = ".tipa"
		}
		rel.FileName = ensureExt(firstNonEmpty(origFileName, appSlug+defaultExt), defaultExt, true)
		if err := moveFile(workingIPA, filepath.Join(stageDir, rel.FileName)); err != nil {
			writeAPIError(w, http.StatusInternalServerError, "failed to store ipa")
			return
		}
		qRes.UntrackTemp("tmp/" + filepath.Base(workingIPA))
		if workingIPA == tmpPath {
			tmpPath = ""
		}
	}

	// Promote staged directory into artifacts/ atomically while token remains marked in-flight.
	if err := os.Rename(stageDir, artDir); err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to finalize artifact directory")
		return
	}
	qRes.UntrackTemp("staging/" + token)
	movedToArt = true

	if s.beforeCommitHook != nil {
		s.beforeCommitHook()
	}

	// Stamp CreatedAt at commit time so slower uploads are ordered by commit sequence rather than start time.
	rel.CreatedAt = s.now()
	if err := s.store.Create(r.Context(), rel); err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to save release record")
		return
	}
	committed = true
	qRes.Release()
	s.enforcePerAppLimit(r.Context(), rel.AppSlug, rel.Kind, ownerScopeForRetention(principal))
	resp := s.buildResponse(rel)
	if fields["silent"] != "true" && fields["silent"] != "1" {
		s.dispatchNotification(resp)
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (s *Server) handleAPIListReleases(w http.ResponseWriter, r *http.Request) {
	if !s.isAdminToken(extractBearer(r)) {
		writeAPIError(w, http.StatusUnauthorized, "admin token required")
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	includeClosed := q.Get("include_closed") == "1" || q.Get("include_closed") == "true"

	list, err := s.store.List(r.Context(), store.ListFilter{
		AppSlug:       strings.TrimSpace(q.Get("app")),
		Kind:          model.Kind(strings.TrimSpace(q.Get("kind"))),
		Query:         strings.TrimSpace(q.Get("q")),
		IncludeClosed: includeClosed,
		Limit:         limit,
		Now:           s.now(),
	})
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to list releases")
		return
	}
	out := make([]model.ReleaseResponse, 0, len(list))
	for _, item := range list {
		out = append(out, s.buildResponse(item))
	}
	writeJSON(w, http.StatusOK, map[string]any{"releases": out})
}

func (s *Server) handleAPIGetRelease(w http.ResponseWriter, r *http.Request) {
	if !s.isAdminToken(extractBearer(r)) {
		writeAPIError(w, http.StatusUnauthorized, "admin token required")
		return
	}
	token, ok := model.NormalizeToken(r.PathValue("token"))
	if !ok {
		writeAPIError(w, http.StatusBadRequest, "invalid token")
		return
	}
	rel, err := s.store.Get(r.Context(), token)
	if errors.Is(err, store.ErrNotFound) {
		writeAPIError(w, http.StatusNotFound, "release not found")
		return
	}
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to query release")
		return
	}
	writeJSON(w, http.StatusOK, s.buildResponse(rel))
}

func (s *Server) handleAPIDeleteRelease(w http.ResponseWriter, r *http.Request) {
	if !s.isAdminToken(extractBearer(r)) {
		writeAPIError(w, http.StatusUnauthorized, "admin token required")
		return
	}
	token, ok := model.NormalizeToken(r.PathValue("token"))
	if !ok {
		writeAPIError(w, http.StatusBadRequest, "invalid token")
		return
	}
	outcome := s.revokeRelease(r.Context(), token, s.now())
	if !outcome.AccessRevoked {
		if strings.Contains(outcome.DBError, store.ErrNotFound.Error()) {
			writeAPIError(w, http.StatusNotFound, "release not found")
			return
		}
		writeAPIError(w, http.StatusInternalServerError, "failed to revoke release")
		return
	}
	status := "revoked"
	if !outcome.FullyCleaned() {
		status = "revoked_pending_cleanup"
	}
	resp := map[string]any{
		"token":            token,
		"status":           status,
		"access_revoked":   outcome.AccessRevoked,
		"files_deleted":    outcome.FilesDeleted,
		"metadata_cleared": outcome.MetadataCleared,
		"reclaimed_bytes":  outcome.ReclaimedBytes,
	}
	if outcome.FileError != "" {
		if outcome.FilesDeleted {
			resp["cleanup_error"] = "artifact files deleted but db size cleanup failed; retry via gc"
		} else {
			resp["cleanup_error"] = "artifact file removal failed; retry via gc"
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleAPIStats(w http.ResponseWriter, r *http.Request) {
	if !s.isAdminToken(extractBearer(r)) {
		writeAPIError(w, http.StatusUnauthorized, "admin token required")
		return
	}
	now := s.now()
	st, err := s.store.Stats(r.Context(), now)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to compute stats")
		return
	}
	apps, _ := s.store.ListAppSummaries(r.Context(), now)
	storage := s.InspectStorage(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"stats":               st,
		"apps":                apps,
		"storage":             storage,
		"max_storage_bytes":   s.cfg.MaxStorageBytes,
		"min_free_disk_bytes": s.cfg.MinFreeDiskBytes,
		"max_upload_bytes":    s.cfg.MaxUploadBytes,
		"preview_domain":      s.cfg.PreviewDomain,
		"zsign_enabled":       s.cfg.ZSign.Enabled(),
		"version":             s.cfg.Version,
		"commit":              s.cfg.Commit,
	})
}

func (s *Server) handleAPIGC(w http.ResponseWriter, r *http.Request) {
	if !s.isAdminToken(extractBearer(r)) {
		writeAPIError(w, http.StatusUnauthorized, "admin token required")
		return
	}
	purged, reclaimed, err := s.RunGC(r.Context())
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "gc failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"purged":          purged,
		"reclaimed_bytes": reclaimed,
	})
}

type pruneRequest struct {
	App  string `json:"app"`
	Keep int    `json:"keep"`
}

func (s *Server) handleAPIPrune(w http.ResponseWriter, r *http.Request) {
	if !s.isAdminToken(extractBearer(r)) {
		writeAPIError(w, http.StatusUnauthorized, "admin token required")
		return
	}
	var req pruneRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid json payload")
		return
	}
	if req.Keep < 1 || req.Keep > 100 {
		writeAPIError(w, http.StatusBadRequest, "keep must be between 1 and 100")
		return
	}
	res, err := s.PruneOldReleases(r.Context(), strings.TrimSpace(req.App), req.Keep)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "prune failed")
		return
	}
	payload := map[string]any{
		"app":             strings.TrimSpace(req.App),
		"keep":            req.Keep,
		"revoked":         res.Revoked,
		"files_deleted":   res.FilesDeleted,
		"reclaimed_bytes": res.ReclaimedBytes,
	}
	if len(res.FailedTokens) > 0 {
		payload["failed_tokens"] = res.FailedTokens
	}
	if len(res.PendingCleanup) > 0 {
		payload["pending_cleanup"] = res.PendingCleanup
	}
	if len(res.PendingMetadataCleanup) > 0 {
		payload["pending_metadata_cleanup"] = res.PendingMetadataCleanup
	}
	writeJSON(w, http.StatusOK, payload)
}

func (s *Server) handleAPIPurgeClosed(w http.ResponseWriter, r *http.Request) {
	if !s.isAdminToken(extractBearer(r)) {
		writeAPIError(w, http.StatusUnauthorized, "admin token required")
		return
	}
	filesPurged, reclaimed, delRel, delGrp, err := s.PurgeClosedRecords(r.Context())
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "purge closed failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"files_purged":     filesPurged,
		"reclaimed_bytes":  reclaimed,
		"deleted_releases": delRel,
		"deleted_groups":   delGrp,
	})
}

func (s *Server) handleAPICreateGroup(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.authenticateAPI(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	var req createGroupRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid json payload")
		return
	}
	if len(req.Tokens) == 0 {
		writeAPIError(w, http.StatusBadRequest, "tokens must contain at least one release token")
		return
	}
	if len(req.Tokens) > 20 {
		writeAPIError(w, http.StatusBadRequest, "a group can contain at most 20 releases")
		return
	}

	var requestedApp string
	if strings.TrimSpace(req.App) != "" {
		var err error
		requestedApp, err = model.NormalizeSlug(req.App)
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, err.Error())
			return
		}
		if !principal.AllowsApp(requestedApp) {
			writeAPIError(w, http.StatusForbidden, "token is not authorized for this app")
			return
		}
	}

	now := s.now()
	seen := make(map[string]struct{}, len(req.Tokens))
	cleanTokens := make([]string, 0, len(req.Tokens))
	var (
		firstRel     *model.Release
		maxExpiresAt *time.Time
		hasNeverExp  bool
	)
	for _, raw := range req.Tokens {
		tok, ok := model.NormalizeToken(raw)
		if !ok {
			writeAPIError(w, http.StatusBadRequest, fmt.Sprintf("invalid release token %q", raw))
			return
		}
		if _, dup := seen[tok]; dup {
			continue
		}
		seen[tok] = struct{}{}
		rel, err := s.store.Get(r.Context(), tok)
		if errors.Is(err, store.ErrNotFound) {
			writeAPIError(w, http.StatusNotFound, fmt.Sprintf("release token %q not found", tok))
			return
		}
		if err != nil {
			writeAPIError(w, http.StatusInternalServerError, "failed to query release")
			return
		}
		if !rel.IsActive(now) {
			writeAPIError(w, http.StatusBadRequest, fmt.Sprintf("release token %q is expired or revoked", tok))
			return
		}
		// Enforce project and principal ownership boundaries on grouping.
		if !principal.AllowsApp(rel.AppSlug) {
			writeAPIError(w, http.StatusForbidden, "token is not authorized to reference one or more releases")
			return
		}
		if principal.Role != "admin" && rel.OwnerID != principal.TokenID {
			writeAPIError(w, http.StatusForbidden, "upload tokens can only group releases created by the same token")
			return
		}
		if s.rejectDisabledKind(w, rel.Kind) {
			return
		}
		if firstRel == nil {
			firstRel = rel
			if requestedApp != "" && rel.AppSlug != requestedApp {
				writeAPIError(w, http.StatusBadRequest, "all releases in a group must belong to the same app")
				return
			}
		} else if rel.AppSlug != firstRel.AppSlug {
			writeAPIError(w, http.StatusBadRequest, "all releases in a group must belong to the same app")
			return
		}

		if rel.ExpiresAt == nil {
			hasNeverExp = true
		} else if !hasNeverExp && (maxExpiresAt == nil || rel.ExpiresAt.After(*maxExpiresAt)) {
			t := *rel.ExpiresAt
			maxExpiresAt = &t
		}
		cleanTokens = append(cleanTokens, tok)
	}

	appSlug := firstRel.AppSlug
	if requestedApp != "" {
		appSlug = requestedApp
	}

	var (
		expiresAt *time.Time
		err       error
	)
	if strings.TrimSpace(req.TTL) != "" {
		expiresAt, err = s.resolveExpiresAt(req.TTL)
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, err.Error())
			return
		}
	} else if !hasNeverExp {
		expiresAt = maxExpiresAt
	}

	groupToken, err := model.GenerateToken()
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to generate group token")
		return
	}
	grp := &model.ReleaseGroup{
		Token:         groupToken,
		OwnerID:       principal.TokenID,
		AppSlug:       appSlug,
		AppName:       firstNonEmpty(req.AppName, firstRel.AppName, appSlug),
		Version:       firstNonEmpty(req.Version, firstRel.Version),
		Notes:         firstNonEmpty(req.Notes, firstRel.Notes),
		ReleaseTokens: cleanTokens,
		CreatedAt:     now,
		ExpiresAt:     expiresAt,
	}
	if err := s.store.CreateGroup(r.Context(), grp); err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to persist release group")
		return
	}

	resp := s.buildGroupResponse(r.Context(), grp, true)
	if !req.Silent {
		s.dispatchGroupNotification(resp)
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (s *Server) handleAPIListGroups(w http.ResponseWriter, r *http.Request) {
	if !s.isAdminToken(extractBearer(r)) {
		writeAPIError(w, http.StatusUnauthorized, "admin token required")
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	includeClosed := q.Get("include_closed") == "1" || q.Get("include_closed") == "true"
	list, err := s.store.ListGroupsAt(r.Context(), strings.TrimSpace(q.Get("app")), strings.TrimSpace(q.Get("q")), includeClosed, limit, s.now())
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to list release groups")
		return
	}
	out := make([]model.ReleaseGroupResponse, 0, len(list))
	for _, g := range list {
		out = append(out, s.buildGroupResponse(r.Context(), g, !includeClosed))
	}
	writeJSON(w, http.StatusOK, map[string]any{"groups": out})
}

func (s *Server) handleAPIGetGroup(w http.ResponseWriter, r *http.Request) {
	if !s.isAdminToken(extractBearer(r)) {
		writeAPIError(w, http.StatusUnauthorized, "admin token required")
		return
	}
	token, ok := model.NormalizeToken(r.PathValue("token"))
	if !ok {
		writeAPIError(w, http.StatusBadRequest, "invalid group token")
		return
	}
	grp, err := s.store.GetGroup(r.Context(), token)
	if errors.Is(err, store.ErrNotFound) {
		writeAPIError(w, http.StatusNotFound, "release group not found")
		return
	}
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to query release group")
		return
	}
	includeClosed := r.URL.Query().Get("include_closed") == "1" || r.URL.Query().Get("include_closed") == "true"
	writeJSON(w, http.StatusOK, s.buildGroupResponse(r.Context(), grp, !includeClosed))
}

func (s *Server) handleAPIDeleteGroup(w http.ResponseWriter, r *http.Request) {
	if !s.isAdminToken(extractBearer(r)) {
		writeAPIError(w, http.StatusUnauthorized, "admin token required")
		return
	}
	token, ok := model.NormalizeToken(r.PathValue("token"))
	if !ok {
		writeAPIError(w, http.StatusBadRequest, "invalid group token")
		return
	}
	revokeChildren := r.URL.Query().Get("revoke_releases") == "1" || r.URL.Query().Get("revoke_releases") == "true"
	childRes, err := s.RevokeGroupCascade(r.Context(), token, revokeChildren)
	if errors.Is(err, store.ErrNotFound) {
		writeAPIError(w, http.StatusNotFound, "release group not found")
		return
	}
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to revoke release group")
		return
	}
	payload := map[string]any{
		"token":            token,
		"status":           "revoked",
		"revoked_releases": revokeChildren,
		"revoked_count":    childRes.Revoked,
		"files_deleted":    childRes.FilesDeleted,
		"reclaimed_bytes":  childRes.ReclaimedBytes,
	}
	if len(childRes.FailedTokens) > 0 {
		payload["failed_tokens"] = childRes.FailedTokens
	}
	if len(childRes.PendingCleanup) > 0 {
		payload["pending_cleanup"] = childRes.PendingCleanup
	}
	if len(childRes.PendingMetadataCleanup) > 0 {
		payload["pending_metadata_cleanup"] = childRes.PendingMetadataCleanup
	}
	writeJSON(w, http.StatusOK, payload)
}

func (s *Server) enforcePerAppLimit(ctx context.Context, appSlug string, kind model.Kind, ownerID string) {
	if s.cfg.MaxReleasesPerApp <= 0 {
		return
	}
	s.retentionMu.Lock()
	defer s.retentionMu.Unlock()

	overflow, err := s.store.ListOverflowByAppOwner(ctx, appSlug, kind, ownerID, s.cfg.MaxReleasesPerApp, s.now())
	if err != nil {
		log.Printf("droplane retention query error (app=%s kind=%s): %s", appSlug, kind, sanitizeErrorForLog(err, s.cfg.DataDir))
		return
	}
	now := s.now()
	for _, token := range overflow {
		out := s.revokeRelease(ctx, token, now)
		if !out.FullyCleaned() {
			log.Printf("droplane retention warning (app=%s token=%s): revoked=%v deleted=%v metadata_cleared=%v db_err=%q file_err=%q",
				appSlug, shortToken(token), out.AccessRevoked, out.FilesDeleted, out.MetadataCleared, out.DBError, out.FileError)
		}
	}
}

func (s *Server) resolveExpiresAt(ttlRaw string) (*time.Time, error) {
	raw := strings.TrimSpace(ttlRaw)
	if raw == "" {
		if s.cfg.DefaultTTL <= 0 {
			return nil, nil
		}
		t := s.now().Add(s.cfg.DefaultTTL)
		return &t, nil
	}
	d, err := ParseHumanDuration(raw)
	if err != nil {
		return nil, err
	}
	if d == 0 {
		return nil, nil
	}
	t := s.now().Add(d)
	return &t, nil
}

func (s *Server) dispatchNotification(resp model.ReleaseResponse) {
	if s.notifier == nil || (s.notifier.WebhookURL == "" && s.notifier.BarkURL == "") {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := s.notifier.SendRelease(ctx, &resp); err != nil {
			log.Printf("droplane notify error (app=%s kind=%s): %v", resp.AppSlug, resp.Kind, err)
		}
	}()
}

func (s *Server) dispatchGroupNotification(resp model.ReleaseGroupResponse) {
	if s.notifier == nil || (s.notifier.WebhookURL == "" && s.notifier.BarkURL == "") {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := s.notifier.SendGroup(ctx, &resp); err != nil {
			log.Printf("droplane group notify error (app=%s): %v", resp.AppSlug, err)
		}
	}()
}

func sanitizeFileName(raw string) string {
	base := filepath.Base(strings.ReplaceAll(raw, "\\", "/"))
	base = strings.TrimSpace(base)
	if base == "" || base == "." || base == "/" {
		return ""
	}
	var b strings.Builder
	for _, r := range base {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := strings.TrimLeft(b.String(), ".")
	if out == "" {
		return "artifact.bin"
	}
	return out
}

func ensureExt(name, ext string, allowIOSAlt bool) string {
	lower := strings.ToLower(name)
	if strings.HasSuffix(lower, ext) {
		return name
	}
	if allowIOSAlt && (strings.HasSuffix(lower, ".ipa") || strings.HasSuffix(lower, ".tipa")) {
		return name
	}
	return name + ext
}

func defaultChannel(k model.Kind) string {
	switch k {
	case model.KindWeb:
		return "preview"
	case model.KindAndroid:
		return "apk"
	case model.KindIOSAdHoc:
		return "adhoc"
	case model.KindIOSTrollStore:
		return "trollstore"
	case model.KindIOSTestFlight:
		return "testflight"
	default:
		return "default"
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func moveFile(src, dst string) error {
	if err := os.Rename(src, dst); err == nil {
		return os.Chmod(dst, 0o640)
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	_ = os.Remove(src)
	return nil
}

func fileSizeAndSHA256(p string) (int64, string, error) {
	f, err := os.Open(p)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return 0, "", err
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

// Keep compiler happy if multipart helper types are referenced by tests.
var _ *multipart.Reader
