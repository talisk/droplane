package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/talisk/droplane/internal/auth"
	"github.com/talisk/droplane/internal/model"
	"github.com/talisk/droplane/internal/notify"
	"github.com/talisk/droplane/internal/server/ui"
	"github.com/talisk/droplane/internal/store"
)

// Server serves the Droplane acceptance hub, public preview routes, REST API, and Admin UI.
type Server struct {
	cfg          Config
	store        *store.Store
	notifier     *notify.Client
	oidc         *auth.OIDCClient
	loginLimiter *auth.LoginLimiter
	pwSem        chan struct{} // bounds concurrent PBKDF2 verifications
	mux          *http.ServeMux
	tmpl         *template.Template
	now          func() time.Time
	startedAt    time.Time
	stopGC       chan struct{}
}

// StorageReport summarizes actual disk footprint and reclaimable directories.
type StorageReport struct {
	ArtifactDiskBytes int64 `json:"artifact_disk_bytes"`
	ArtifactDirCount  int   `json:"artifact_dir_count"`
	ReclaimableDirs   int   `json:"reclaimable_dirs"`
	ReclaimableBytes  int64 `json:"reclaimable_bytes"`
	DBBytes           int64 `json:"db_bytes"`
}

// New initializes storage, templates, routes, and background GC support.
func New(cfg Config) (*Server, error) {
	cfg.BaseURL = strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	cfg.PreviewDomain = normalizePreviewDomain(cfg.PreviewDomain)
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.AdminSessionTTL <= 0 {
		cfg.AdminSessionTTL = 7 * 24 * time.Hour
	}
	if cfg.OIDC.Enabled() && strings.TrimSpace(cfg.OIDC.RedirectURL) == "" {
		cfg.OIDC.RedirectURL = cfg.BaseURL + "/admin/auth/oidc/callback"
	}

	var oidcClient *auth.OIDCClient
	if cfg.OIDC.Enabled() {
		var err error
		oidcClient, err = auth.NewOIDCClient(cfg.OIDC)
		if err != nil {
			return nil, fmt.Errorf("init oidc client: %w", err)
		}
	}

	for _, sub := range []string{"", "artifacts", "tmp"} {
		if err := os.MkdirAll(filepath.Join(cfg.DataDir, sub), 0o750); err != nil {
			return nil, fmt.Errorf("prepare data dir: %w", err)
		}
	}

	st, err := store.Open(filepath.Join(cfg.DataDir, "droplane.db"))
	if err != nil {
		return nil, err
	}

	hashedStatic := func(rel string) string {
		urlPath := "/" + rel
		if b, readErr := ui.FS.ReadFile(rel); readErr == nil && len(b) > 0 {
			sum := sha256.Sum256(b)
			urlPath += "?v=" + hex.EncodeToString(sum[:4])
		}
		return urlPath
	}
	styleCSSURL := hashedStatic("static/style.css")
	faviconSVGURL := hashedStatic("static/favicon.svg")
	faviconPNGURL := hashedStatic("static/favicon-32.png")
	appleIconURL := hashedStatic("static/apple-touch-icon.png")

	funcMap := template.FuncMap{
		"staticCSS":        func() string { return styleCSSURL },
		"staticFaviconSVG": func() string { return faviconSVGURL },
		"staticFaviconPNG": func() string { return faviconPNGURL },
		"staticAppleIcon":  func() string { return appleIconURL },
		"formatBytes":      formatBytes,
		"formatDuration": formatHumanDuration,
		"kindLabel": func(k string) string {
			return model.Kind(k).Label()
		},
		"shortToken": func(tok string) string {
			if len(tok) > 10 {
				return tok[:10] + "…"
			}
			return tok
		},
		"truncate": func(s string, max int) string {
			r := []rune(strings.TrimSpace(s))
			if max <= 0 || len(r) <= max {
				return string(r)
			}
			return string(r[:max]) + "…"
		},
		"authMethodLabel": func(m string) string {
			switch m {
			case "password+2fa":
				return "密码 + 2FA"
			case "password+recovery":
				return "密码 + 恢复码"
			case "password":
				return "本地密码"
			case "oidc":
				return "OIDC SSO"
			case "token":
				return "管理员令牌"
			default:
				return m
			}
		},
		"formatTime": func(t time.Time) string {
			return t.UTC().Format("2006-01-02 15:04 UTC")
		},
		"formatTimePtr": func(t *time.Time) string {
			if t == nil {
				return "永不过期"
			}
			return t.UTC().Format("2006-01-02 15:04 UTC")
		},
		"join": strings.Join,
		"shortSHA": func(s string) string {
			if len(s) > 12 {
				return s[:12]
			}
			return s
		},
	}

	tmpl, err := template.New("droplane").Funcs(funcMap).ParseFS(ui.FS, "templates/*.html")
	if err != nil {
		_ = st.Close()
		return nil, fmt.Errorf("parse embedded templates: %w", err)
	}

	s := &Server{
		cfg:   cfg,
		store: st,
		notifier: &notify.Client{
			WebhookURL: cfg.WebhookURL,
			BarkURL:    cfg.BarkURL,
		},
		oidc:         oidcClient,
		loginLimiter: auth.NewLoginLimiter(10, 15*time.Minute),
		pwSem:        make(chan struct{}, 4),
		mux:          http.NewServeMux(),
		tmpl:         tmpl,
		now:          func() time.Time { return time.Now().UTC() },
		startedAt:    time.Now().UTC(),
		stopGC:       make(chan struct{}),
	}
	if err := s.bootstrapAdminAccount(context.Background()); err != nil {
		_ = st.Close()
		return nil, err
	}
	// Never retain bootstrap plaintext password in memory after hashing into SQLite.
	s.cfg.AdminPassword = ""
	s.registerRoutes()
	return s, nil
}

// Close stops background workers and closes SQLite cleanly.
func (s *Server) Close() error {
	select {
	case <-s.stopGC:
	default:
		close(s.stopGC)
	}
	return s.store.Close()
}

// StartGC launches the periodic garbage collector for expired/revoked artifacts.
func (s *Server) StartGC() {
	if s.cfg.GCInterval <= 0 {
		return
	}
	go func() {
		ticker := time.NewTicker(s.cfg.GCInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
				purged, reclaimed, err := s.RunGC(ctx)
				cancel()
				if err != nil {
					log.Printf("droplane gc error: %v", err)
				} else if purged > 0 {
					log.Printf("droplane gc purged %d artifacts (%s reclaimed)", purged, formatBytes(reclaimed))
				}
			case <-s.stopGC:
				return
			}
		}
	}()
}

// RunGC removes files belonging to expired or revoked releases and cleans orphan directories.
func (s *Server) RunGC(ctx context.Context) (purged int, reclaimed int64, err error) {
	tokens, err := s.store.ListPurgeCandidates(ctx, s.now())
	if err != nil {
		return 0, 0, err
	}
	for _, token := range tokens {
		dir := s.artifactDir(token)
		if _, statErr := os.Stat(dir); statErr == nil {
			sz := dirSize(dir)
			if rmErr := os.RemoveAll(dir); rmErr == nil {
				purged++
				reclaimed += sz
			}
		}
	}

	// Clean any orphan folders in artifacts/ that do not exist in SQLite.
	entries, err := os.ReadDir(filepath.Join(s.cfg.DataDir, "artifacts"))
	if err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			if _, err := s.store.Get(ctx, e.Name()); err == store.ErrNotFound {
				dir := filepath.Join(s.cfg.DataDir, "artifacts", e.Name())
				sz := dirSize(dir)
				if rmErr := os.RemoveAll(dir); rmErr == nil {
					purged++
					reclaimed += sz
				}
			}
		}
	}
	// Clean expired server-side admin sessions.
	_, _ = s.store.PurgeExpiredAdminSessions(ctx, s.now())
	return purged, reclaimed, nil
}

// InspectStorage audits actual disk usage under DataDir/artifacts and SQLite files.
func (s *Server) InspectStorage(ctx context.Context) StorageReport {
	var rep StorageReport
	activeSet, err := s.store.ListActiveTokenSet(ctx, s.now())
	if err != nil {
		activeSet = map[string]struct{}{}
	}
	artRoot := filepath.Join(s.cfg.DataDir, "artifacts")
	if entries, err := os.ReadDir(artRoot); err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			sz := dirSize(filepath.Join(artRoot, e.Name()))
			rep.ArtifactDirCount++
			rep.ArtifactDiskBytes += sz
			if _, ok := activeSet[e.Name()]; !ok {
				rep.ReclaimableDirs++
				rep.ReclaimableBytes += sz
			}
		}
	}
	for _, name := range []string{"droplane.db", "droplane.db-wal", "droplane.db-shm"} {
		if fi, err := os.Stat(filepath.Join(s.cfg.DataDir, name)); err == nil && !fi.IsDir() {
			rep.DBBytes += fi.Size()
		}
	}
	return rep
}

// RevokeBatch revokes multiple releases and deletes their artifact directories.
func (s *Server) RevokeBatch(ctx context.Context, rawTokens []string) (revoked int, reclaimed int64, err error) {
	now := s.now()
	seen := make(map[string]struct{}, len(rawTokens))
	for _, raw := range rawTokens {
		tok, ok := model.NormalizeToken(raw)
		if !ok {
			continue
		}
		if _, dup := seen[tok]; dup {
			continue
		}
		seen[tok] = struct{}{}
		if revErr := s.store.Revoke(ctx, tok, now); revErr != nil {
			continue
		}
		dir := s.artifactDir(tok)
		sz := dirSize(dir)
		_ = os.RemoveAll(dir)
		revoked++
		reclaimed += sz
	}
	return revoked, reclaimed, nil
}

// PruneOldReleases keeps the newest keepLatest active releases per (app_slug, kind)
// and revokes + deletes all older active releases. If appSlug is empty, applies globally.
func (s *Server) PruneOldReleases(ctx context.Context, appSlug string, keepLatest int) (revoked int, reclaimed int64, err error) {
	if keepLatest < 1 {
		return 0, 0, fmt.Errorf("keepLatest must be >= 1")
	}
	targets, err := s.store.ListOldActiveByRetention(ctx, appSlug, keepLatest, s.now())
	if err != nil {
		return 0, 0, err
	}
	if len(targets) == 0 {
		return 0, 0, nil
	}
	return s.RevokeBatch(ctx, targets)
}

// PurgeClosedRecords removes all expired/revoked/orphan files on disk and deletes closed DB rows.
func (s *Server) PurgeClosedRecords(ctx context.Context) (filesPurged int, reclaimed int64, deletedReleases int64, deletedGroups int64, err error) {
	filesPurged, reclaimed, err = s.RunGC(ctx)
	if err != nil {
		return 0, 0, 0, 0, err
	}
	deletedReleases, deletedGroups, err = s.store.PurgeClosed(ctx, s.now())
	return filesPurged, reclaimed, deletedReleases, deletedGroups, err
}

// RevokeGroupCascade revokes a release group and optionally revokes + deletes all child releases.
func (s *Server) RevokeGroupCascade(ctx context.Context, token string, revokeChildren bool) (revokedChildren int, reclaimed int64, err error) {
	grp, err := s.store.GetGroup(ctx, token)
	if err != nil {
		return 0, 0, err
	}
	now := s.now()
	if err := s.store.RevokeGroup(ctx, token, now); err != nil {
		return 0, 0, err
	}
	if revokeChildren {
		revokedChildren, reclaimed, err = s.RevokeBatch(ctx, grp.ReleaseTokens)
	}
	return revokedChildren, reclaimed, err
}

func (s *Server) registerRoutes() {
	// Static assets for embedded UI (with nosniff and safe caching).
	staticFS := http.FileServer(http.FS(ui.FS))
	s.mux.Handle("GET /static/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.URL.Query().Get("v") != "" {
			w.Header().Set("Cache-Control", "public, max-age=604800")
		} else {
			w.Header().Set("Cache-Control", "public, max-age=3600")
		}
		staticFS.ServeHTTP(w, r)
	}))
	s.mux.HandleFunc("GET /favicon.ico", s.serveEmbeddedStatic("static/favicon.ico", "image/x-icon"))
	s.mux.HandleFunc("GET /apple-touch-icon.png", s.serveEmbeddedStatic("static/apple-touch-icon.png", "image/png"))

	// Minimal health check (no internal details).
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	// Public unguessable artifact routes.
	s.mux.HandleFunc("GET /r/{token}", s.handleLanding)
	s.mux.HandleFunc("GET /g/{token}", s.handleGroupLanding)
	s.mux.HandleFunc("GET /d/{token}/{filename}", s.handleDownload)
	s.mux.HandleFunc("HEAD /d/{token}/{filename}", s.handleDownload)
	s.mux.HandleFunc("GET /m/{token}/manifest.plist", s.handleManifest)
	s.mux.HandleFunc("GET /q/{tokenAndExt}", s.handleQR)
	s.mux.HandleFunc("GET /qg/{tokenAndExt}", s.handleGroupQR)
	s.mux.HandleFunc("GET /i/{token}", s.handleIcon)
	s.mux.HandleFunc("GET /w/{token}", s.handleWebPathRedirect)
	s.mux.HandleFunc("GET /w/{token}/{rest...}", s.handleWebPath)
	s.mux.HandleFunc("HEAD /w/{token}/{rest...}", s.handleWebPath)

	// Authenticated REST API v1.
	s.mux.HandleFunc("POST /api/v1/releases", s.handleAPICreateRelease)
	s.mux.HandleFunc("GET /api/v1/releases", s.handleAPIListReleases)
	s.mux.HandleFunc("GET /api/v1/releases/{token}", s.handleAPIGetRelease)
	s.mux.HandleFunc("DELETE /api/v1/releases/{token}", s.handleAPIDeleteRelease)
	s.mux.HandleFunc("POST /api/v1/groups", s.handleAPICreateGroup)
	s.mux.HandleFunc("GET /api/v1/groups", s.handleAPIListGroups)
	s.mux.HandleFunc("GET /api/v1/groups/{token}", s.handleAPIGetGroup)
	s.mux.HandleFunc("DELETE /api/v1/groups/{token}", s.handleAPIDeleteGroup)
	s.mux.HandleFunc("GET /api/v1/stats", s.handleAPIStats)
	s.mux.HandleFunc("POST /api/v1/gc", s.handleAPIGC)
	s.mux.HandleFunc("POST /api/v1/prune", s.handleAPIPrune)
	s.mux.HandleFunc("POST /api/v1/purge-closed", s.handleAPIPurgeClosed)

	// Private Admin UI & Auth (Standalone + 2FA + OIDC + Security Console).
	s.mux.HandleFunc("GET /admin", s.handleAdminIndex)
	s.mux.HandleFunc("GET /admin/", s.handleAdminIndex)
	s.mux.HandleFunc("POST /admin/login", s.handleAdminLogin)
	s.mux.HandleFunc("GET /admin/login/2fa", s.handleAdmin2FAPage)
	s.mux.HandleFunc("POST /admin/login/2fa", s.handleAdmin2FAVerify)
	s.mux.HandleFunc("GET /admin/auth/oidc/login", s.handleAdminOIDCLogin)
	s.mux.HandleFunc("GET /admin/auth/oidc/callback", s.handleAdminOIDCCallback)
	s.mux.HandleFunc("POST /admin/logout", s.handleAdminLogout)
	s.mux.HandleFunc("GET /admin/security", s.handleAdminSecurityPage)
	s.mux.HandleFunc("POST /admin/security/account", s.handleAdminUpdateAccount)
	s.mux.HandleFunc("POST /admin/security/2fa/begin", s.handleAdmin2FABegin)
	s.mux.HandleFunc("POST /admin/security/2fa/confirm", s.handleAdmin2FAConfirm)
	s.mux.HandleFunc("POST /admin/security/2fa/recovery", s.handleAdmin2FARecovery)
	s.mux.HandleFunc("POST /admin/security/2fa/disable", s.handleAdmin2FADisable)
	s.mux.HandleFunc("POST /admin/security/token-login", s.handleAdminToggleTokenLogin)
	s.mux.HandleFunc("POST /admin/security/sessions/revoke", s.handleAdminRevokeSession)
	s.mux.HandleFunc("POST /admin/security/sessions/revoke-others", s.handleAdminRevokeOtherSessions)
	s.mux.HandleFunc("POST /admin/revoke/{token}", s.handleAdminRevoke)
	s.mux.HandleFunc("POST /admin/revoke-batch", s.handleAdminRevokeBatch)
	s.mux.HandleFunc("POST /admin/prune", s.handleAdminPrune)
	s.mux.HandleFunc("POST /admin/groups/revoke/{token}", s.handleAdminRevokeGroup)
	s.mux.HandleFunc("POST /admin/gc", s.handleAdminGC)
	s.mux.HandleFunc("POST /admin/purge-closed", s.handleAdminPurgeClosed)

	// Default catch-all returns 404 so root & unknown paths never enumerate releases.
	s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})
}

func (s *Server) serveEmbeddedStatic(relPath, contentType string) http.HandlerFunc {
	data, err := ui.FS.ReadFile(relPath)
	return func(w http.ResponseWriter, r *http.Request) {
		if err != nil || len(data) == 0 {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "public, max-age=604800")
		_, _ = w.Write(data)
	}
}

// ServeHTTP intercepts wildcard web preview hosts before delegating to main routes.
// Any request matching PreviewDomain or *.PreviewDomain is strictly isolated from the
// primary mux (never serving /admin, /api, or /r/* even for invalid/nested subdomains).
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if isPreviewHost, token := s.matchPreviewHost(r.Host); isPreviewHost {
		if token == "" {
			setPublicPrivacyHeaders(w)
			http.NotFound(w, r)
			return
		}
		s.serveWebPreview(w, r, token, r.URL.Path)
		return
	}
	s.mux.ServeHTTP(w, r)
}

func (s *Server) matchPreviewHost(hostHeader string) (isPreviewHost bool, token string) {
	pd := normalizePreviewDomain(s.cfg.PreviewDomain)
	if pd == "" {
		return false, ""
	}
	host := hostHeader
	if h, _, err := net.SplitHostPort(hostHeader); err == nil {
		host = h
	}
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == pd {
		return true, ""
	}
	suffix := "." + pd
	if !strings.HasSuffix(host, suffix) {
		return false, ""
	}
	sub := strings.TrimSuffix(host, suffix)
	// Reject nested subdomains like a.b.<preview-domain> and invalid tokens.
	if strings.Contains(sub, ".") {
		return true, ""
	}
	tok, ok := model.NormalizeToken(sub)
	if !ok {
		return true, ""
	}
	return true, tok
}

func (s *Server) artifactDir(token string) string {
	return filepath.Join(s.cfg.DataDir, "artifacts", token)
}

func (s *Server) isAdminToken(candidate string) bool {
	if candidate == "" || s.cfg.AdminToken == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(candidate), []byte(s.cfg.AdminToken)) == 1
}

func (s *Server) isUploadToken(candidate string) bool {
	if s.isAdminToken(candidate) {
		return true
	}
	for _, t := range s.cfg.UploadTokens {
		if t != "" && subtle.ConstantTimeCompare([]byte(candidate), []byte(t)) == 1 {
			return true
		}
	}
	return false
}

func extractBearer(r *http.Request) string {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	if tok := strings.TrimSpace(r.Header.Get("X-Droplane-Token")); tok != "" {
		return tok
	}
	return ""
}

func (s *Server) buildResponse(r *model.Release) model.ReleaseResponse {
	return model.ReleaseResponse{
		Release: *r,
		URLs:    model.BuildURLs(r, s.cfg.BaseURL, s.cfg.PreviewDomain),
	}
}

func (s *Server) buildGroupResponse(ctx context.Context, g *model.ReleaseGroup, activeOnly bool) model.ReleaseGroupResponse {
	now := s.now()
	rels := make([]model.ReleaseResponse, 0, len(g.ReleaseTokens))
	for _, tok := range g.ReleaseTokens {
		r, err := s.store.Get(ctx, tok)
		if err != nil {
			continue
		}
		if activeOnly && !r.IsActive(now) {
			continue
		}
		rels = append(rels, s.buildResponse(r))
	}
	return model.ReleaseGroupResponse{
		ReleaseGroup: *g,
		URLs:         model.BuildGroupURLs(g.Token, s.cfg.BaseURL),
		Releases:     rels,
	}
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeAPIError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func dirSize(root string) int64 {
	var total int64
	_ = filepath.Walk(root, func(_ string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			total += info.Size()
		}
		return nil
	})
	return total
}

func formatBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

func formatHumanDuration(d time.Duration) string {
	if d <= 0 {
		return "永不过期"
	}
	if d >= 24*time.Hour {
		days := int(d / (24 * time.Hour))
		remHours := int((d % (24 * time.Hour)) / time.Hour)
		if remHours == 0 {
			return fmt.Sprintf("%d 天", days)
		}
		return fmt.Sprintf("%d 天 %d 小时", days, remHours)
	}
	if d >= time.Hour {
		hours := int(d / time.Hour)
		remMins := int((d % time.Hour) / time.Minute)
		if remMins == 0 {
			return fmt.Sprintf("%d 小时", hours)
		}
		return fmt.Sprintf("%d 小时 %d 分钟", hours, remMins)
	}
	if d >= time.Minute {
		return fmt.Sprintf("%d 分钟", int(d/time.Minute))
	}
	return fmt.Sprintf("%d 秒", int(d/time.Second))
}
