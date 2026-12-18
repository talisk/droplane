package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/talisk/droplane/internal/artifact"
	"github.com/talisk/droplane/internal/model"
	"github.com/talisk/droplane/internal/signer"
	"github.com/talisk/droplane/internal/store"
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

func (s *Server) handleAPICreateRelease(w http.ResponseWriter, r *http.Request) {
	if !s.isUploadToken(extractBearer(r)) {
		writeAPIError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	ct := r.Header.Get("Content-Type")
	mediaType, _, _ := mime.ParseMediaType(ct)

	if mediaType == "application/json" {
		s.handleAPICreateJSON(w, r)
		return
	}
	if strings.HasPrefix(mediaType, "multipart/") {
		s.handleAPICreateMultipart(w, r)
		return
	}
	writeAPIError(w, http.StatusUnsupportedMediaType, "expected multipart/form-data or application/json")
}

func (s *Server) handleAPICreateJSON(w http.ResponseWriter, r *http.Request) {
	var req jsonCreateRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid json payload")
		return
	}
	if req.Kind != model.KindIOSTestFlight {
		writeAPIError(w, http.StatusBadRequest, "json creation is only supported for ios-testflight; upload files with multipart/form-data")
		return
	}
	if err := validateExternalURL(req.ExternalURL); err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	appSlug, err := model.NormalizeSlug(req.App)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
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
	s.enforcePerAppLimit(r.Context(), rel.AppSlug, rel.Kind)
	resp := s.buildResponse(rel)
	if !req.Silent {
		s.dispatchNotification(resp)
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (s *Server) handleAPICreateMultipart(w http.ResponseWriter, r *http.Request) {
	// Stream multipart parts directly to disk without buffering large binaries in RAM.
	mr, err := r.MultipartReader()
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid multipart request")
		return
	}

	fields := make(map[string]string)
	var (
		tmpPath      string
		origFileName string
		uploadedSize int64
		fileSHA256   string
	)
	defer func() {
		if tmpPath != "" {
			_ = os.Remove(tmpPath)
		}
	}()

	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, fmt.Sprintf("read multipart stream: %v", err))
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
			hasher := sha256.New()
			maxBytes := s.cfg.MaxUploadBytes
			if maxBytes <= 0 {
				maxBytes = 512 << 20
			}
			n, copyErr := io.Copy(io.MultiWriter(tmpFile, hasher), io.LimitReader(part, maxBytes+1))
			closeErr := tmpFile.Close()
			_ = part.Close()
			if copyErr != nil || closeErr != nil {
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
			val, err := io.ReadAll(io.LimitReader(part, 64<<10))
			_ = part.Close()
			if err != nil {
				writeAPIError(w, http.StatusBadRequest, "failed to read form field")
				return
			}
			fields[name] = strings.TrimSpace(string(val))
		}
	}

	kind := model.Kind(strings.ToLower(fields["kind"]))
	if !model.ValidKind(kind) {
		writeAPIError(w, http.StatusBadRequest, "invalid or missing kind (expected: web, android, ios-adhoc, ios-trollstore, ios-testflight)")
		return
	}

	appSlug, err := model.NormalizeSlug(fields["app"])
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	expiresAt, err := s.resolveExpiresAt(fields["ttl"])
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}

	if kind == model.KindIOSTestFlight {
		extURL := fields["external_url"]
		if err := validateExternalURL(extURL); err != nil {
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
			ExternalURL: extURL,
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
		s.enforcePerAppLimit(r.Context(), rel.AppSlug, rel.Kind)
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

	// Enforce global storage quota before extracting or saving.
	if s.cfg.MaxStorageBytes > 0 {
		st, err := s.store.Stats(r.Context(), s.now())
		if err == nil && st.TotalBytes+uploadedSize > s.cfg.MaxStorageBytes {
			// Try reclaiming expired/revoked files once before rejecting.
			_, _, _ = s.RunGC(r.Context())
			st, _ = s.store.Stats(r.Context(), s.now())
			if st.TotalBytes+uploadedSize > s.cfg.MaxStorageBytes {
				writeAPIError(w, http.StatusInsufficientStorage, "storage quota exceeded; revoke old releases or run gc")
				return
			}
		}
	}

	token, err := model.GenerateToken()
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to generate token")
		return
	}

	artDir := s.artifactDir(token)
	if err := os.MkdirAll(artDir, 0o750); err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to create artifact directory")
		return
	}
	committed := false
	defer func() {
		if !committed {
			_ = os.RemoveAll(artDir)
		}
	}()

	rel := &model.Release{
		Token:       token,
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
		webDir := filepath.Join(artDir, "web")
		res, err := artifact.ExtractWebZip(tmpPath, webDir, s.cfg.MaxWebExtractSize, s.cfg.MaxWebFiles)
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, fmt.Sprintf("invalid web bundle: %v", err))
			return
		}
		if s.cfg.MaxStorageBytes > 0 {
			st, _ := s.store.Stats(r.Context(), s.now())
			if st.TotalBytes+res.TotalBytes > s.cfg.MaxStorageBytes {
				writeAPIError(w, http.StatusInsufficientStorage, "extracted web bundle exceeds storage quota")
				return
			}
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
			// Reject only if not even a valid APK zip with AndroidManifest.xml.
			if apkInfo == nil {
				writeAPIError(w, http.StatusBadRequest, fmt.Sprintf("invalid apk: %v", err))
				return
			}
		}
		if apkInfo != nil {
			if fields["app_name"] == "" && apkInfo.AppName != "" {
				rel.AppName = apkInfo.AppName
			}
			rel.BundleID = firstNonEmpty(fields["bundle_id"], apkInfo.PackageName)
			rel.Version = firstNonEmpty(fields["version"], apkInfo.VersionName)
			rel.BuildNumber = firstNonEmpty(fields["build_number"], apkInfo.VersionCode)
			rel.Meta.MinOSVersion = apkInfo.MinSDK
			rel.Meta.TargetSDK = apkInfo.TargetSDK
			rel.Meta.SignType = apkInfo.SignType
			if len(apkInfo.IconPNG) > 0 {
				if err := os.WriteFile(filepath.Join(artDir, "icon.png"), apkInfo.IconPNG, 0o640); err == nil {
					rel.HasIcon = true
				}
			}
		}
		rel.FileName = ensureExt(firstNonEmpty(origFileName, appSlug+".apk"), ".apk", false)
		if err := moveFile(tmpPath, filepath.Join(artDir, rel.FileName)); err != nil {
			writeAPIError(w, http.StatusInternalServerError, "failed to store apk")
			return
		}
		tmpPath = ""

	case model.KindIOSAdHoc, model.KindIOSTrollStore:
		workingIPA := tmpPath
		// Optional server-side zsign re-signing for Ad-Hoc when explicitly requested and configured.
		if kind == model.KindIOSAdHoc && (fields["resign"] == "true" || fields["resign"] == "1") {
			if !s.cfg.ZSign.Enabled() {
				writeAPIError(w, http.StatusBadRequest, "server-side zsign is not configured; sign locally or configure DROPLANE_ZSIGN_*")
				return
			}
			resignedPath := tmpPath + ".resigned.ipa"
			if err := signer.ResignWithZSign(r.Context(), s.cfg.ZSign, tmpPath, resignedPath); err != nil {
				writeAPIError(w, http.StatusBadRequest, fmt.Sprintf("server zsign failed: %v", err))
				return
			}
			defer os.Remove(resignedPath)
			workingIPA = resignedPath
			if sz, digest, err := fileSizeAndSHA256(workingIPA); err == nil {
				rel.FileSize = sz
				rel.SHA256 = digest
			}
		}

		ipaInfo, err := artifact.ParseIPA(workingIPA)
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, fmt.Sprintf("invalid ipa/tipa: %v", err))
			return
		}
		if fields["app_name"] == "" && ipaInfo.AppName != "" {
			rel.AppName = ipaInfo.AppName
		}
		rel.BundleID = firstNonEmpty(fields["bundle_id"], ipaInfo.BundleID)
		rel.Version = firstNonEmpty(fields["version"], ipaInfo.Version)
		rel.BuildNumber = firstNonEmpty(fields["build_number"], ipaInfo.BuildNumber)
		rel.Meta.MinOSVersion = ipaInfo.MinOSVersion
		rel.Meta.SignType = ipaInfo.SignType
		rel.Meta.TeamName = ipaInfo.TeamName
		rel.Meta.ProfileName = ipaInfo.ProfileName
		rel.Meta.ProvisionExpiresAt = ipaInfo.ProvisionExpiresAt
		rel.Meta.ProvisionedDeviceCount = ipaInfo.ProvisionedDeviceCount
		rel.Meta.ProvisionedDeviceSuffixes = ipaInfo.ProvisionedDeviceSuffixes
		if kind == model.KindIOSTrollStore && (rel.Meta.SignType == "" || rel.Meta.SignType == "unsigned") {
			rel.Meta.SignType = "trollstore"
		}
		if len(ipaInfo.IconPNG) > 0 {
			if err := os.WriteFile(filepath.Join(artDir, "icon.png"), ipaInfo.IconPNG, 0o640); err == nil {
				rel.HasIcon = true
			}
		}

		defaultExt := ".ipa"
		if kind == model.KindIOSTrollStore && strings.HasSuffix(strings.ToLower(origFileName), ".tipa") {
			defaultExt = ".tipa"
		}
		rel.FileName = ensureExt(firstNonEmpty(origFileName, appSlug+defaultExt), defaultExt, true)
		if err := moveFile(workingIPA, filepath.Join(artDir, rel.FileName)); err != nil {
			writeAPIError(w, http.StatusInternalServerError, "failed to store ipa")
			return
		}
		if workingIPA == tmpPath {
			tmpPath = ""
		}
	}

	if err := s.store.Create(r.Context(), rel); err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to save release record")
		return
	}
	committed = true
	s.enforcePerAppLimit(r.Context(), rel.AppSlug, rel.Kind)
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
	if !s.isUploadToken(extractBearer(r)) {
		writeAPIError(w, http.StatusUnauthorized, "unauthorized")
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
	if err := s.store.Revoke(r.Context(), token, s.now()); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAPIError(w, http.StatusNotFound, "release not found")
			return
		}
		writeAPIError(w, http.StatusInternalServerError, "failed to revoke release")
		return
	}
	_ = os.RemoveAll(s.artifactDir(token))
	writeJSON(w, http.StatusOK, map[string]any{"token": token, "status": "revoked"})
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
		"stats":             st,
		"apps":              apps,
		"storage":           storage,
		"max_storage_bytes": s.cfg.MaxStorageBytes,
		"max_upload_bytes":  s.cfg.MaxUploadBytes,
		"preview_domain":    s.cfg.PreviewDomain,
		"zsign_enabled":     s.cfg.ZSign.Enabled(),
		"version":           s.cfg.Version,
		"commit":            s.cfg.Commit,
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
	revoked, reclaimed, err := s.PruneOldReleases(r.Context(), strings.TrimSpace(req.App), req.Keep)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "prune failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"app":             strings.TrimSpace(req.App),
		"keep":            req.Keep,
		"revoked":         revoked,
		"reclaimed_bytes": reclaimed,
	})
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
	if !s.isUploadToken(extractBearer(r)) {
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
		if firstRel == nil {
			firstRel = rel
		}
		if rel.ExpiresAt == nil {
			hasNeverExp = true
		} else if !hasNeverExp && (maxExpiresAt == nil || rel.ExpiresAt.After(*maxExpiresAt)) {
			t := *rel.ExpiresAt
			maxExpiresAt = &t
		}
		cleanTokens = append(cleanTokens, tok)
	}

	appSlug, err := model.NormalizeSlug(firstNonEmpty(req.App, firstRel.AppSlug))
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}

	var expiresAt *time.Time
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
	if !s.isUploadToken(extractBearer(r)) {
		writeAPIError(w, http.StatusUnauthorized, "unauthorized")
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
	writeJSON(w, http.StatusOK, s.buildGroupResponse(r.Context(), grp, false))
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
	revokedChildren, reclaimed, err := s.RevokeGroupCascade(r.Context(), token, revokeChildren)
	if errors.Is(err, store.ErrNotFound) {
		writeAPIError(w, http.StatusNotFound, "release group not found")
		return
	}
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to revoke release group")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"token":            token,
		"status":           "revoked",
		"revoked_releases": revokeChildren,
		"revoked_count":    revokedChildren,
		"reclaimed_bytes":  reclaimed,
	})
}

func (s *Server) enforcePerAppLimit(ctx context.Context, appSlug string, kind model.Kind) {
	if s.cfg.MaxReleasesPerApp <= 0 {
		return
	}
	overflow, err := s.store.ListOverflowByApp(ctx, appSlug, kind, s.cfg.MaxReleasesPerApp, s.now())
	if err != nil {
		return
	}
	for _, token := range overflow {
		if err := s.store.Revoke(ctx, token, s.now()); err == nil {
			_ = os.RemoveAll(s.artifactDir(token))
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
			log.Printf("droplane notify error: %v", err)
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
			log.Printf("droplane group notify error: %v", err)
		}
	}()
}

func validateExternalURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("external_url must be a valid https URL")
	}
	return nil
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
