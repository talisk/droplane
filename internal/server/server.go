package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/talisk/droplane/internal/auth"
	"github.com/talisk/droplane/internal/model"
	"github.com/talisk/droplane/internal/notify"
	"github.com/talisk/droplane/internal/server/ui"
	"github.com/talisk/droplane/internal/store"
)

type tokenPrincipal struct {
	Secret      string
	TokenID     string
	Role        string // "admin", "sign", "upload"
	AllowedApps map[string]struct{}
	CanResign   bool
}

func (p *tokenPrincipal) AllowsApp(appSlug string) bool {
	if p == nil {
		return false
	}
	if len(p.AllowedApps) == 0 {
		return true
	}
	_, ok := p.AllowedApps[strings.ToLower(strings.TrimSpace(appSlug))]
	return ok
}

// RevokeOutcome separates access revocation, file deletion, DB metadata cleanup, and actually reclaimed disk space.
type RevokeOutcome struct {
	Token           string `json:"token"`
	AccessRevoked   bool   `json:"access_revoked"`
	FilesDeleted    bool   `json:"files_deleted"`
	MetadataCleared bool   `json:"metadata_cleared"`
	ReclaimedBytes  int64  `json:"reclaimed_bytes"`
	DBError         string `json:"db_error,omitempty"`
	FileError       string `json:"file_error,omitempty"`
}

// FullyCleaned reports whether access was revoked, disk files were deleted, and DB size metadata was cleared without error.
func (o RevokeOutcome) FullyCleaned() bool {
	return o.AccessRevoked && o.FilesDeleted && o.MetadataCleared && o.DBError == "" && o.FileError == ""
}

// BatchRevokeResult summarizes batch revocation with truthful per-stage partial-failure reporting.
type BatchRevokeResult struct {
	Revoked                int      `json:"revoked"`
	FilesDeleted           int      `json:"files_deleted"`
	MetadataCleared        int      `json:"metadata_cleared"`
	ReclaimedBytes         int64    `json:"reclaimed_bytes"`
	FailedTokens           []string `json:"failed_tokens,omitempty"`
	PendingCleanup         []string `json:"pending_cleanup,omitempty"`
	PendingMetadataCleanup []string `json:"pending_metadata_cleanup,omitempty"`
}

// Server serves the Droplane acceptance hub, public preview routes, REST API, and Admin UI.
type Server struct {
	cfg               Config
	store             *store.Store
	dataLock          *os.File
	notifier          *notify.Client
	oidc              *auth.OIDCClient
	loginLimiter      *auth.LoginLimiter
	pwSem             chan struct{} // bounds concurrent PBKDF2 verifications
	uploadSem         chan struct{} // bounds concurrent heavy upload/parse/extract operations
	principals        []tokenPrincipal
	trustedProxies    []netip.Prefix
	mux               *http.ServeMux
	tmpl              *template.Template
	now               func() time.Time
	startedAt         time.Time
	stopGC            chan struct{}
	quotaMu           sync.Mutex
	reservedBytes     int64
	activeTempEntries map[string]struct{} // active "tmp/<name>" and "staging/<name>" entries covered by reservedBytes
	gcMu              sync.Mutex
	tokenLoginMu      sync.Mutex // serialize token session issuance with web policy changes
	retentionMu       sync.Mutex
	inflightMu        sync.RWMutex
	inflight          map[string]struct{}
	beforeCommitHook  func()                              // test-only hook invoked right before store.Create
	removeDirFn       func(string) error                  // injectable in tests to simulate disk cleanup failures
	clearFileSizeFn   func(context.Context, string) error // injectable in tests to simulate post-delete DB metadata failure
	freeDiskBytesFn   func(string) (int64, error)         // injectable in tests to simulate low free disk headroom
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
	if cfg.MaxConcurrentUploads <= 0 {
		cfg.MaxConcurrentUploads = 4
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

	for _, sub := range []string{"", "artifacts", "staging", "tmp"} {
		if err := os.MkdirAll(filepath.Join(cfg.DataDir, sub), 0o750); err != nil {
			return nil, fmt.Errorf("prepare data dir: %w", err)
		}
	}
	// Acquire exclusive single-instance lock on DataDir before touching staging/ or SQLite
	// so two server processes cannot race on shared staging/GC directories.
	dataLock, err := acquireDataDirLock(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	// Clear any leftover uncommitted staging directories from a prior crashed process.
	cleanStaleStagingDir(filepath.Join(cfg.DataDir, "staging"), time.Time{}, nil)

	st, err := store.Open(filepath.Join(cfg.DataDir, "droplane.db"))
	if err != nil {
		releaseDataDirLock(dataLock)
		return nil, err
	}

	principals, err := buildTokenPrincipals(cfg)
	if err != nil {
		_ = st.Close()
		releaseDataDirLock(dataLock)
		return nil, err
	}
	trustedProxies, err := resolveTrustedProxies(cfg)
	if err != nil {
		_ = st.Close()
		releaseDataDirLock(dataLock)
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
		"formatDuration":   formatHumanDuration,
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
		"join":      strings.Join,
		"hasPrefix": strings.HasPrefix,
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
		releaseDataDirLock(dataLock)
		return nil, fmt.Errorf("parse embedded templates: %w", err)
	}

	s := &Server{
		cfg:      cfg,
		store:    st,
		dataLock: dataLock,
		notifier: &notify.Client{
			WebhookURL: cfg.WebhookURL,
			BarkURL:    cfg.BarkURL,
		},
		oidc:              oidcClient,
		loginLimiter:      auth.NewLoginLimiter(10, 15*time.Minute),
		pwSem:             make(chan struct{}, 4),
		uploadSem:         make(chan struct{}, cfg.MaxConcurrentUploads),
		principals:        principals,
		trustedProxies:    trustedProxies,
		mux:               http.NewServeMux(),
		tmpl:              tmpl,
		now:               func() time.Time { return time.Now().UTC() },
		startedAt:         time.Now().UTC(),
		stopGC:            make(chan struct{}),
		activeTempEntries: make(map[string]struct{}),
		inflight:          make(map[string]struct{}),
		removeDirFn:       os.RemoveAll,
		clearFileSizeFn:   st.ClearReleaseFileSize,
		freeDiskBytesFn:   volumeFreeBytes,
	}
	if err := s.bootstrapAdminAccount(context.Background()); err != nil {
		_ = st.Close()
		releaseDataDirLock(dataLock)
		return nil, err
	}
	if err := s.migratePlaintextTOTPSecret(context.Background()); err != nil {
		_ = st.Close()
		releaseDataDirLock(dataLock)
		return nil, err
	}
	if s.cfg.AdminOIDCOnly {
		if _, err := st.DeleteNonOIDCAdminSessions(context.Background()); err != nil {
			_ = st.Close()
			releaseDataDirLock(dataLock)
			return nil, fmt.Errorf("purge non-oidc sessions on startup: %w", err)
		}
	} else {
		allowed, _ := s.isTokenLoginAllowed(context.Background())
		if err := st.PurgeStaleTokenSessions(context.Background(), allowed, s.tokenLoginPolicyHash()); err != nil {
			_ = s.Close()
			return nil, fmt.Errorf("apply token login policy on startup: %w", err)
		}
	}
	// Never retain bootstrap plaintext password in memory after hashing into SQLite.
	s.cfg.AdminPassword = ""
	s.registerRoutes()
	return s, nil
}

func buildTokenPrincipals(cfg Config) ([]tokenPrincipal, error) {
	out := make([]tokenPrincipal, 0, len(cfg.SignTokens)+len(cfg.UploadTokens))
	addList := func(rawList []string, role string, canResign bool) error {
		for _, entry := range rawList {
			secret, apps, err := parseScopedTokenEntry(entry)
			if err != nil {
				return err
			}
			var appSet map[string]struct{}
			if len(apps) > 0 {
				appSet = make(map[string]struct{}, len(apps))
				for _, a := range apps {
					appSet[a] = struct{}{}
				}
			}
			out = append(out, tokenPrincipal{
				Secret:      secret,
				TokenID:     tokenFingerprint(secret),
				Role:        role,
				AllowedApps: appSet,
				CanResign:   canResign,
			})
		}
		return nil
	}
	if err := addList(cfg.SignTokens, "sign", true); err != nil {
		return nil, err
	}
	if err := addList(cfg.UploadTokens, "upload", false); err != nil {
		return nil, err
	}
	return out, nil
}

func tokenFingerprint(secret string) string {
	sum := sha256.Sum256([]byte("droplane-token-id:" + secret))
	return hex.EncodeToString(sum[:8]) // 16 hex chars, non-reversible identifier
}

func resolveTrustedProxies(cfg Config) ([]netip.Prefix, error) {
	if len(cfg.TrustedProxyCIDRs) > 0 {
		return parseTrustedProxyCIDRs(cfg.TrustedProxyCIDRs)
	}
	// Default strictly to loopback peers only; deployments behind non-loopback proxies
	// (such as a Docker bridge or reverse proxy VM) must explicitly set DROPLANE_TRUSTED_PROXY_CIDRS.
	return []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("::1/128"),
	}, nil
}

// oidcPolicyHash derives a deterministic fingerprint of the active OIDC issuer, client ID,
// allowlists, and OIDC-only policy so tightening OIDC access control immediately invalidates
// previously issued OIDC sessions.
func (s *Server) oidcPolicyHash() string {
	if s.oidc == nil {
		return ""
	}
	sortCopy := func(in []string) []string {
		out := make([]string, 0, len(in))
		for _, v := range in {
			if t := strings.TrimSpace(v); t != "" {
				out = append(out, t)
			}
		}
		sort.Strings(out)
		return out
	}
	h := sha256.New()
	h.Write([]byte("droplane-oidc-policy-v1\n"))
	h.Write([]byte(strings.TrimSpace(s.cfg.OIDC.Issuer) + "\n"))
	h.Write([]byte(strings.TrimSpace(s.cfg.OIDC.ClientID) + "\n"))
	h.Write([]byte(strings.Join(sortCopy(s.cfg.OIDC.AllowedSubjects), ",") + "\n"))
	h.Write([]byte(strings.Join(sortCopy(s.cfg.OIDC.AllowedEmails), ",") + "\n"))
	h.Write([]byte(strings.Join(sortCopy(s.cfg.OIDC.AllowedGroups), ",") + "\n"))
	if s.cfg.AdminOIDCOnly {
		h.Write([]byte("oidc-only=1\n"))
	} else {
		h.Write([]byte("oidc-only=0\n"))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Close stops background workers, closes SQLite, and releases the data directory lock.
func (s *Server) Close() error {
	select {
	case <-s.stopGC:
	default:
		close(s.stopGC)
	}
	err := s.store.Close()
	releaseDataDirLock(s.dataLock)
	s.dataLock = nil
	return err
}

// StartupWarnings returns non-fatal operational advisories to log when starting `droplane serve`.
func (s *Server) StartupWarnings() []string {
	var warnings []string
	if allowed, _ := s.isTokenLoginAllowed(context.Background()); allowed {
		warnings = append(warnings, "admin token web login is enabled and does not require TOTP; after verifying another login method, disable it in /admin/security or set DROPLANE_ADMIN_ALLOW_TOKEN_LOGIN=false")
	}
	z := s.cfg.ZSign
	if z.P12Path != "" || z.ProvisionPath != "" || z.CertPath != "" || z.P12Password != "" || len(s.cfg.SignTokens) > 0 {
		if _, err := z.CheckSigningMaterial(s.now()); err != nil {
			warnings = append(warnings, "server-side signing unavailable: "+err.Error())
		}
		if z.Enabled() {
			if !s.cfg.RequireSignToken {
				warnings = append(warnings, "admin API token can request server-side signing; set DROPLANE_ZSIGN_REQUIRE_SIGN_TOKEN=true to require a dedicated token")
			} else if len(s.cfg.SignTokens) == 0 {
				warnings = append(warnings, "server-side signing requires a dedicated token but DROPLANE_SIGN_TOKENS is empty")
			}
			if len(z.AllowedAppBundles) == 0 {
				warnings = append(warnings, "server-side signing has no app-to-bundle bindings; set DROPLANE_ZSIGN_APP_BUNDLES to restrict each app")
			}
			if len(z.AllowedTeamIDs) == 0 {
				warnings = append(warnings, "server-side signing trusts the profile's team; pin DROPLANE_ZSIGN_ALLOWED_TEAM_IDS")
			}
			for _, p := range s.principals {
				if p.CanResign && len(p.AllowedApps) == 0 {
					warnings = append(warnings, "DROPLANE_SIGN_TOKENS contains unscoped credentials; use app:secret entries")
					break
				}
			}
		}
	}
	if parsed, err := url.Parse(s.cfg.BaseURL); err == nil {
		baseHost := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
		if isExampleDomain(baseHost) {
			warnings = append(warnings, fmt.Sprintf("DROPLANE_BASE_URL (%q) appears to use an example placeholder domain", s.cfg.BaseURL))
		}
	}
	if s.cfg.MaxStorageBytes > 0 {
		if totalBytes, err := volumeTotalBytes(s.cfg.DataDir); err == nil && totalBytes > 0 && s.cfg.MaxStorageBytes > totalBytes {
			warnings = append(warnings, fmt.Sprintf("DROPLANE_MAX_STORAGE_GB (%s) exceeds total volume capacity of %s (%s); uploads will still honor DROPLANE_MIN_FREE_DISK_MB (%s), consider lowering DROPLANE_MAX_STORAGE_GB",
				formatBytes(s.cfg.MaxStorageBytes), s.cfg.DataDir, formatBytes(totalBytes), formatBytes(s.cfg.MinFreeDiskBytes)))
		}
	}
	return warnings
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
					log.Printf("droplane gc error: %s", sanitizeErrorForLog(err, s.cfg.DataDir))
				} else if purged > 0 {
					log.Printf("droplane gc purged %d artifacts (%s reclaimed)", purged, formatBytes(reclaimed))
				}
			case <-s.stopGC:
				return
			}
		}
	}()
}

func (s *Server) markInflight(token string) {
	s.inflightMu.Lock()
	s.inflight[token] = struct{}{}
	s.inflightMu.Unlock()
}

func (s *Server) unmarkInflight(token string) {
	s.inflightMu.Lock()
	delete(s.inflight, token)
	s.inflightMu.Unlock()
}

func (s *Server) isInflight(token string) bool {
	s.inflightMu.RLock()
	_, ok := s.inflight[token]
	s.inflightMu.RUnlock()
	return ok
}

func (s *Server) removeDir(dir string) error {
	if s.removeDirFn != nil {
		return s.removeDirFn(dir)
	}
	return os.RemoveAll(dir)
}

func cleanStaleStagingDir(stageRoot string, olderThan time.Time, skipFn func(string) bool) {
	entries, err := os.ReadDir(stageRoot)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if skipFn != nil && skipFn(e.Name()) {
			continue
		}
		if !olderThan.IsZero() {
			if fi, err := e.Info(); err == nil && !fi.ModTime().Before(olderThan) {
				continue
			}
		}
		_ = os.RemoveAll(filepath.Join(stageRoot, e.Name()))
	}
}

func shortToken(tok string) string {
	if len(tok) <= 6 {
		return "***"
	}
	return tok[:6] + "…"
}

var releaseTokenInTextRE = regexp.MustCompile(`(^|[^a-zA-Z0-9])([a-zA-Z2-7]{26})($|[^a-zA-Z0-9])`)

// sanitizeErrorForLog strips the server DataDir prefix, redacts any 26-char release tokens
// appearing inside filesystem paths or error messages, and collapses control newlines.
func sanitizeErrorForLog(err error, dataDir string) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	if dataDir != "" {
		clean := filepath.Clean(dataDir)
		msg = strings.ReplaceAll(msg, clean, "<data_dir>")
		if dataDir != clean {
			msg = strings.ReplaceAll(msg, dataDir, "<data_dir>")
		}
	}
	// Run twice to handle adjacent token matches separated by a single delimiter.
	for i := 0; i < 2; i++ {
		msg = releaseTokenInTextRE.ReplaceAllStringFunc(msg, func(m string) string {
			sub := releaseTokenInTextRE.FindStringSubmatch(m)
			if len(sub) != 4 {
				return m
			}
			return sub[1] + shortToken(sub[2]) + sub[3]
		})
	}
	msg = strings.ReplaceAll(msg, "\r", " ")
	msg = strings.ReplaceAll(msg, "\n", " ")
	return msg
}

func (s *Server) clearReleaseFileSize(ctx context.Context, token string) error {
	if s.clearFileSizeFn != nil {
		return s.clearFileSizeFn(ctx, token)
	}
	return s.store.ClearReleaseFileSize(ctx, token)
}

func (s *Server) freeDiskBytes(path string) (int64, error) {
	if s.freeDiskBytesFn != nil {
		return s.freeDiskBytesFn(path)
	}
	return volumeFreeBytes(path)
}

func (s *Server) cleanStaleTmpDir(olderThan time.Time) {
	tmpRoot := filepath.Join(s.cfg.DataDir, "tmp")
	entries, err := os.ReadDir(tmpRoot)
	if err != nil {
		return
	}
	s.quotaMu.Lock()
	activeSnapshot := make(map[string]struct{}, len(s.activeTempEntries))
	for k := range s.activeTempEntries {
		activeSnapshot[k] = struct{}{}
	}
	s.quotaMu.Unlock()

	for _, e := range entries {
		if _, active := activeSnapshot["tmp/"+e.Name()]; active {
			continue
		}
		if !olderThan.IsZero() {
			if fi, err := e.Info(); err == nil && !fi.ModTime().Before(olderThan) {
				continue
			}
		}
		_ = os.RemoveAll(filepath.Join(tmpRoot, e.Name()))
	}
}

// RunGC removes files belonging to expired or revoked releases and cleans orphan directories
// while strictly protecting in-flight uploads from deletion. Serialized by gcMu alongside revokeRelease.
func (s *Server) RunGC(ctx context.Context) (purged int, reclaimed int64, err error) {
	s.gcMu.Lock()
	defer s.gcMu.Unlock()

	now := s.now()
	tokens, err := s.store.ListPurgeCandidates(ctx, now)
	if err != nil {
		return 0, 0, err
	}
	var firstErr error
	for _, token := range tokens {
		if s.isInflight(token) {
			continue
		}
		dir := s.artifactDir(token)
		if _, statErr := os.Stat(dir); os.IsNotExist(statErr) {
			if clrErr := s.clearReleaseFileSize(ctx, token); clrErr != nil && firstErr == nil {
				firstErr = fmt.Errorf("clear file size metadata for %s: %s", shortToken(token), sanitizeErrorForLog(clrErr, s.cfg.DataDir))
			}
			continue
		} else if statErr != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("inspect artifact %s: %s", shortToken(token), sanitizeErrorForLog(statErr, s.cfg.DataDir))
			}
			continue
		}
		sz := dirSize(dir)
		if rmErr := s.removeDir(dir); rmErr != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("remove artifact %s: %s", shortToken(token), sanitizeErrorForLog(rmErr, s.cfg.DataDir))
			}
			continue
		}
		if _, stillErr := os.Stat(dir); !os.IsNotExist(stillErr) {
			if firstErr == nil {
				firstErr = fmt.Errorf("artifact directory %s still exists after removal", shortToken(token))
			}
			continue
		}
		purged++
		reclaimed += sz
		if clrErr := s.clearReleaseFileSize(ctx, token); clrErr != nil && firstErr == nil {
			firstErr = fmt.Errorf("clear file size metadata for %s: %s", shortToken(token), sanitizeErrorForLog(clrErr, s.cfg.DataDir))
		}
	}

	// Clean any orphan folders in artifacts/ that do not exist in SQLite and are not in-flight.
	entries, readErr := os.ReadDir(filepath.Join(s.cfg.DataDir, "artifacts"))
	if readErr != nil {
		if firstErr == nil {
			firstErr = readErr
		}
	} else {
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			name := e.Name()
			if s.isInflight(name) {
				continue
			}
			_, getErr := s.store.Get(ctx, name)
			if getErr != nil && !errors.Is(getErr, store.ErrNotFound) {
				if firstErr == nil {
					firstErr = getErr
				}
				continue
			}
			if errors.Is(getErr, store.ErrNotFound) {
				// Re-check in-flight state before removing to prevent racing with an active publish.
				if s.isInflight(name) {
					continue
				}
				dir := filepath.Join(s.cfg.DataDir, "artifacts", name)
				sz := dirSize(dir)
				if rmErr := s.removeDir(dir); rmErr != nil {
					if firstErr == nil {
						firstErr = fmt.Errorf("remove orphan %s: %s", shortToken(name), sanitizeErrorForLog(rmErr, s.cfg.DataDir))
					}
					continue
				}
				if _, stillErr := os.Stat(dir); os.IsNotExist(stillErr) {
					purged++
					reclaimed += sz
				} else if firstErr == nil {
					firstErr = fmt.Errorf("orphan directory %s still exists after removal", shortToken(name))
				}
			}
		}
	}

	// Clean abandoned staging directories and untracked tmp orphans older than 1 hour.
	cleanStaleStagingDir(filepath.Join(s.cfg.DataDir, "staging"), now.Add(-time.Hour), s.isInflight)
	s.cleanStaleTmpDir(now.Add(-time.Hour))

	// Clean expired server-side admin sessions and 2FA challenges.
	if _, purgeErr := s.store.PurgeExpiredAdminSessions(ctx, now); purgeErr != nil && firstErr == nil {
		firstErr = purgeErr
	}
	return purged, reclaimed, firstErr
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
			if _, ok := activeSet[e.Name()]; !ok && !s.isInflight(e.Name()) {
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

// revokeRelease revokes a single release in SQLite first and only counts disk bytes as reclaimed
// once the underlying directory has actually been removed. Serialized under gcMu so concurrent
// RunGC / revoke / retention calls never double-count reclaimed bytes for the same directory.
func (s *Server) revokeRelease(ctx context.Context, token string, now time.Time) RevokeOutcome {
	s.gcMu.Lock()
	defer s.gcMu.Unlock()

	out := RevokeOutcome{Token: token}
	if err := s.store.Revoke(ctx, token, now); err != nil {
		out.DBError = sanitizeErrorForLog(err, s.cfg.DataDir)
		return out
	}
	out.AccessRevoked = true

	dir := s.artifactDir(token)
	if _, statErr := os.Stat(dir); os.IsNotExist(statErr) {
		out.FilesDeleted = true
		if clrErr := s.clearReleaseFileSize(ctx, token); clrErr != nil {
			out.FileError = sanitizeErrorForLog(clrErr, s.cfg.DataDir)
		} else {
			out.MetadataCleared = true
		}
		return out
	} else if statErr != nil {
		out.FileError = sanitizeErrorForLog(statErr, s.cfg.DataDir)
		return out
	}

	sz := dirSize(dir)
	if err := s.removeDir(dir); err != nil {
		out.FileError = sanitizeErrorForLog(err, s.cfg.DataDir)
		return out
	}
	if _, statErr := os.Stat(dir); !os.IsNotExist(statErr) {
		out.FileError = "artifact directory still exists after removal"
		return out
	}
	out.FilesDeleted = true
	out.ReclaimedBytes = sz
	if clrErr := s.clearReleaseFileSize(ctx, token); clrErr != nil {
		out.FileError = sanitizeErrorForLog(clrErr, s.cfg.DataDir)
	} else {
		out.MetadataCleared = true
	}
	return out
}

// RevokeBatchDetailed revokes multiple releases and reports truthful per-stage outcomes.
func (s *Server) RevokeBatchDetailed(ctx context.Context, rawTokens []string) BatchRevokeResult {
	now := s.now()
	seen := make(map[string]struct{}, len(rawTokens))
	var res BatchRevokeResult
	for _, raw := range rawTokens {
		tok, ok := model.NormalizeToken(raw)
		if !ok {
			if strings.TrimSpace(raw) != "" {
				res.FailedTokens = append(res.FailedTokens, raw)
			}
			continue
		}
		if _, dup := seen[tok]; dup {
			continue
		}
		seen[tok] = struct{}{}
		outcome := s.revokeRelease(ctx, tok, now)
		if !outcome.AccessRevoked {
			res.FailedTokens = append(res.FailedTokens, tok)
			continue
		}
		res.Revoked++
		if outcome.FilesDeleted {
			res.FilesDeleted++
			res.ReclaimedBytes += outcome.ReclaimedBytes
		}
		if outcome.MetadataCleared {
			res.MetadataCleared++
		}
		if !outcome.FilesDeleted {
			res.PendingCleanup = append(res.PendingCleanup, tok)
		} else if !outcome.MetadataCleared || outcome.FileError != "" {
			res.PendingMetadataCleanup = append(res.PendingMetadataCleanup, tok)
		}
	}
	return res
}

// RevokeBatch revokes multiple releases and deletes their artifact directories.
func (s *Server) RevokeBatch(ctx context.Context, rawTokens []string) (revoked int, reclaimed int64, err error) {
	res := s.RevokeBatchDetailed(ctx, rawTokens)
	if len(res.FailedTokens) > 0 || len(res.PendingCleanup) > 0 || len(res.PendingMetadataCleanup) > 0 {
		return res.Revoked, res.ReclaimedBytes, fmt.Errorf("partial revoke failure: %d db failed, %d file cleanup pending, %d metadata cleanup pending",
			len(res.FailedTokens), len(res.PendingCleanup), len(res.PendingMetadataCleanup))
	}
	return res.Revoked, res.ReclaimedBytes, nil
}

// PruneOldReleases keeps the newest keepLatest active releases per (app_slug, kind)
// and revokes + deletes all older active releases. If appSlug is empty, applies globally.
func (s *Server) PruneOldReleases(ctx context.Context, appSlug string, keepLatest int) (BatchRevokeResult, error) {
	if keepLatest < 1 {
		return BatchRevokeResult{}, fmt.Errorf("keepLatest must be >= 1")
	}
	targets, err := s.store.ListOldActiveByRetention(ctx, appSlug, keepLatest, s.now())
	if err != nil {
		return BatchRevokeResult{}, err
	}
	if len(targets) == 0 {
		return BatchRevokeResult{}, nil
	}
	return s.RevokeBatchDetailed(ctx, targets), nil
}

// PurgeClosedRecords removes all expired/revoked/orphan files on disk and deletes closed DB rows.
func (s *Server) PurgeClosedRecords(ctx context.Context) (filesPurged int, reclaimed int64, deletedReleases int64, deletedGroups int64, err error) {
	filesPurged, reclaimed, err = s.RunGC(ctx)
	if err != nil {
		return 0, 0, 0, 0, err
	}
	deletedReleases, deletedGroups, err = s.store.PurgeClosedCleaned(ctx, s.now())
	return filesPurged, reclaimed, deletedReleases, deletedGroups, err
}

// RevokeGroupCascade revokes a release group and optionally revokes + deletes all child releases.
func (s *Server) RevokeGroupCascade(ctx context.Context, token string, revokeChildren bool) (BatchRevokeResult, error) {
	grp, err := s.store.GetGroup(ctx, token)
	if err != nil {
		return BatchRevokeResult{}, err
	}
	now := s.now()
	if err := s.store.RevokeGroup(ctx, token, now); err != nil {
		return BatchRevokeResult{}, err
	}
	if revokeChildren {
		return s.RevokeBatchDetailed(ctx, grp.ReleaseTokens), nil
	}
	return BatchRevokeResult{}, nil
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
	s.mux.HandleFunc("GET /api/v1/auth/whoami", s.handleAPIWhoAmI)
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
	s.mux.HandleFunc("GET /admin/skills", s.handleAdminSkillsPage)
	s.mux.HandleFunc("GET /admin/skills/bundle.zip", s.handleAdminSkillsBundle)
	s.mux.HandleFunc("GET /admin/skills/{slug}/download", s.handleAdminSkillDownload)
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
			w.Header().Set("Cache-Control", "no-store")
			http.NotFound(w, r)
			return
		}
		s.serveWebPreview(w, r, token, r.URL.Path, true)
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

func (s *Server) stagingDir(token string) string {
	return filepath.Join(s.cfg.DataDir, "staging", token)
}

func (s *Server) isAdminToken(candidate string) bool {
	if candidate == "" || s.cfg.AdminToken == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(candidate), []byte(s.cfg.AdminToken)) == 1
}

func (s *Server) authenticateAPI(r *http.Request) (*tokenPrincipal, bool) {
	candidate := extractBearer(r)
	if candidate == "" {
		return nil, false
	}
	if s.isAdminToken(candidate) {
		return &tokenPrincipal{
			TokenID:   "admin",
			Role:      "admin",
			CanResign: !s.cfg.RequireSignToken,
		}, true
	}
	for i := range s.principals {
		p := &s.principals[i]
		if subtle.ConstantTimeCompare([]byte(candidate), []byte(p.Secret)) == 1 {
			return p, true
		}
	}
	return nil, false
}

func (s *Server) isUploadToken(candidate string) bool {
	if s.isAdminToken(candidate) {
		return true
	}
	for i := range s.principals {
		if subtle.ConstantTimeCompare([]byte(candidate), []byte(s.principals[i].Secret)) == 1 {
			return true
		}
	}
	return false
}

func extractBearer(r *http.Request) string {
	authHdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(authHdr) > 7 && strings.EqualFold(authHdr[:7], "Bearer ") {
		return strings.TrimSpace(authHdr[7:])
	}
	if tok := strings.TrimSpace(r.Header.Get("X-Droplane-Token")); tok != "" {
		return tok
	}
	return ""
}

// quotaReservation tracks reserved bytes and tracked temporary/staging entries for a single in-flight upload
// and releases them on completion or error.
type quotaReservation struct {
	srv      *Server
	reserved int64
	tracked  map[string]struct{}
	released bool
}

var (
	errQuotaExceeded    = errors.New("storage quota exceeded")
	errQuotaUnavailable = errors.New("storage quota stats unavailable")
)

func strictDirSize(root string) (int64, error) {
	var total int64
	err := filepath.Walk(root, func(_ string, info os.FileInfo, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if info != nil && !info.IsDir() {
			total += info.Size()
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return total, nil
}

// currentQuotaDiskUsageLocked separates committed artifacts, untracked orphan files in tmp/ & staging/,
// and disk bytes currently written under tracked activeTempEntries so orphan files can NEVER cancel out
// not-yet-written active reservations.
func (s *Server) currentQuotaDiskUsageLocked(ctx context.Context) (committed, orphanDisk, trackedDisk int64, err error) {
	st, err := s.store.Stats(ctx, s.now())
	if err != nil {
		return 0, 0, 0, fmt.Errorf("%w: %v", errQuotaUnavailable, err)
	}
	artDisk, err := strictDirSize(filepath.Join(s.cfg.DataDir, "artifacts"))
	if err != nil {
		return 0, 0, 0, fmt.Errorf("%w: inspect artifacts: %v", errQuotaUnavailable, err)
	}
	committed = st.TotalBytes
	if artDisk > committed {
		committed = artDisk
	}
	for _, sub := range []string{"tmp", "staging"} {
		subRoot := filepath.Join(s.cfg.DataDir, sub)
		entries, readErr := os.ReadDir(subRoot)
		if readErr != nil {
			if os.IsNotExist(readErr) {
				continue
			}
			return 0, 0, 0, fmt.Errorf("%w: inspect %s: %v", errQuotaUnavailable, sub, readErr)
		}
		for _, e := range entries {
			entryPath := filepath.Join(subRoot, e.Name())
			var sz int64
			if e.IsDir() {
				dirSz, dirErr := strictDirSize(entryPath)
				if dirErr != nil {
					return 0, 0, 0, fmt.Errorf("%w: inspect %s: %v", errQuotaUnavailable, sub, dirErr)
				}
				sz = dirSz
			} else {
				fi, infoErr := e.Info()
				if infoErr != nil {
					if os.IsNotExist(infoErr) {
						continue
					}
					return 0, 0, 0, fmt.Errorf("%w: inspect %s: %v", errQuotaUnavailable, sub, infoErr)
				}
				sz = fi.Size()
			}
			if _, active := s.activeTempEntries[sub+"/"+e.Name()]; active {
				trackedDisk += sz
			} else {
				orphanDisk += sz
			}
		}
	}
	return committed, orphanDisk, trackedDisk, nil
}

// TrackTemp registers a top-level entry under DataDir/tmp or DataDir/staging (e.g. "tmp/upload-123" or "staging/<tok>")
// as owned by this active reservation so it is accounted under active reservations rather than orphanDisk.
func (q *quotaReservation) TrackTemp(rel string) {
	if q == nil || q.srv == nil || rel == "" {
		return
	}
	q.srv.quotaMu.Lock()
	if !q.released {
		if q.tracked == nil {
			q.tracked = make(map[string]struct{})
		}
		q.tracked[rel] = struct{}{}
		q.srv.activeTempEntries[rel] = struct{}{}
	}
	q.srv.quotaMu.Unlock()
}

// UntrackTemp removes a previously tracked entry after it has been deleted or moved out of tmp/staging.
func (q *quotaReservation) UntrackTemp(rel string) {
	if q == nil || q.srv == nil || rel == "" {
		return
	}
	q.srv.quotaMu.Lock()
	delete(q.tracked, rel)
	delete(q.srv.activeTempEntries, rel)
	q.srv.quotaMu.Unlock()
}

// quotaStreamWriter incrementally reserves storage quota BEFORE each write chunk reaches disk,
// bounding peak disk footprint even for unknown-length chunked/io.Pipe uploads.
type quotaStreamWriter struct {
	ctx       context.Context
	qRes      *quotaReservation
	written   int64
	chunkStep int64
}

func (w *quotaStreamWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	nextWritten := w.written + int64(len(p))
	if w.qRes != nil && nextWritten > w.qRes.reserved {
		target := nextWritten
		if w.chunkStep > 0 {
			rem := target % w.chunkStep
			if rem != 0 {
				target += w.chunkStep - rem
			}
			if maxS := w.qRes.srv.cfg.MaxStorageBytes; maxS > 0 && target > maxS && nextWritten <= maxS {
				target = nextWritten
			}
		}
		if err := w.qRes.Adjust(w.ctx, target); err != nil {
			if target > nextWritten {
				if err2 := w.qRes.Adjust(w.ctx, nextWritten); err2 == nil {
					w.written = nextWritten
					return len(p), nil
				}
			}
			return 0, err
		}
	}
	w.written = nextWritten
	return len(p), nil
}

func (s *Server) reserveQuota(ctx context.Context, bytesNeeded int64) (*quotaReservation, error) {
	if bytesNeeded < 0 {
		bytesNeeded = 0
	}
	qr := &quotaReservation{srv: s}
	if s.cfg.MaxStorageBytes <= 0 && s.cfg.MinFreeDiskBytes <= 0 {
		return qr, nil
	}
	if err := qr.Adjust(ctx, bytesNeeded); err != nil {
		return nil, err
	}
	return qr, nil
}

func (s *Server) quotaActiveFootprintLocked(trackedDisk int64) int64 {
	if trackedDisk > s.reservedBytes {
		return trackedDisk
	}
	return s.reservedBytes
}

func (q *quotaReservation) Adjust(ctx context.Context, newTotal int64) error {
	if q == nil || q.srv == nil || (q.srv.cfg.MaxStorageBytes <= 0 && q.srv.cfg.MinFreeDiskBytes <= 0) {
		return nil
	}
	if newTotal < 0 {
		newTotal = 0
	}
	s := q.srv

	tryReserve := func() (bool, error) {
		s.quotaMu.Lock()
		defer s.quotaMu.Unlock()
		if q.released {
			return false, fmt.Errorf("quota reservation already released")
		}
		committed, orphanDisk, trackedDisk, err := s.currentQuotaDiskUsageLocked(ctx)
		if err != nil {
			return false, err
		}
		delta := newTotal - q.reserved
		if delta > 0 {
			activeFootprint := s.quotaActiveFootprintLocked(trackedDisk)
			if s.cfg.MaxStorageBytes > 0 && committed+orphanDisk+activeFootprint+delta > s.cfg.MaxStorageBytes {
				return false, nil
			}
			if s.cfg.MinFreeDiskBytes > 0 {
				freeBytes, freeErr := s.freeDiskBytes(s.cfg.DataDir)
				if freeErr != nil {
					return false, fmt.Errorf("%w: inspect free disk space: %v", errQuotaUnavailable, freeErr)
				}
				unwritten := s.reservedBytes - trackedDisk
				if unwritten < 0 {
					unwritten = 0
				}
				if freeBytes-unwritten-delta < s.cfg.MinFreeDiskBytes {
					return false, nil
				}
			}
		}
		s.reservedBytes += delta
		q.reserved = newTotal
		return true, nil
	}

	ok, err := tryReserve()
	if err != nil {
		return err
	}
	if ok {
		return nil
	}

	// Attempt one GC pass outside quotaMu to reclaim expired/revoked files before rejecting.
	_, _, _ = s.RunGC(ctx)

	ok, err = tryReserve()
	if err != nil {
		return err
	}
	if !ok {
		return errQuotaExceeded
	}
	return nil
}

// ReserveUpTo atomically reserves up to preferredTotal (at least minRequiredTotal) within both
// MaxStorageBytes and MinFreeDiskBytes, returning the exact granted total so external tools such
// as zsign can be hard-capped to the exact pre-reserved disk budget.
func (q *quotaReservation) ReserveUpTo(ctx context.Context, preferredTotal, minRequiredTotal int64) (int64, error) {
	if q == nil || q.srv == nil || (q.srv.cfg.MaxStorageBytes <= 0 && q.srv.cfg.MinFreeDiskBytes <= 0) {
		return preferredTotal, nil
	}
	if preferredTotal < minRequiredTotal {
		preferredTotal = minRequiredTotal
	}
	s := q.srv

	tryGrant := func() (int64, bool, error) {
		s.quotaMu.Lock()
		defer s.quotaMu.Unlock()
		if q.released {
			return 0, false, fmt.Errorf("quota reservation already released")
		}
		committed, orphanDisk, trackedDisk, err := s.currentQuotaDiskUsageLocked(ctx)
		if err != nil {
			return 0, false, err
		}
		maxAllowedTotal := preferredTotal
		if s.cfg.MaxStorageBytes > 0 {
			activeFootprint := s.quotaActiveFootprintLocked(trackedDisk)
			availDelta := s.cfg.MaxStorageBytes - (committed + orphanDisk + activeFootprint)
			capTotal := q.reserved + availDelta
			if capTotal < maxAllowedTotal {
				maxAllowedTotal = capTotal
			}
		}
		if s.cfg.MinFreeDiskBytes > 0 {
			freeBytes, freeErr := s.freeDiskBytes(s.cfg.DataDir)
			if freeErr != nil {
				return 0, false, fmt.Errorf("%w: inspect free disk space: %v", errQuotaUnavailable, freeErr)
			}
			unwritten := s.reservedBytes - trackedDisk
			if unwritten < 0 {
				unwritten = 0
			}
			availDelta := freeBytes - unwritten - s.cfg.MinFreeDiskBytes
			capTotal := q.reserved + availDelta
			if capTotal < maxAllowedTotal {
				maxAllowedTotal = capTotal
			}
		}
		if maxAllowedTotal < minRequiredTotal {
			return 0, false, nil
		}
		delta := maxAllowedTotal - q.reserved
		s.reservedBytes += delta
		q.reserved = maxAllowedTotal
		return maxAllowedTotal, true, nil
	}

	granted, ok, err := tryGrant()
	if err != nil {
		return 0, err
	}
	if ok {
		return granted, nil
	}

	_, _, _ = s.RunGC(ctx)

	granted, ok, err = tryGrant()
	if err != nil {
		return 0, err
	}
	if !ok {
		return 0, errQuotaExceeded
	}
	return granted, nil
}

func (q *quotaReservation) Release() {
	if q == nil || q.srv == nil {
		return
	}
	q.srv.quotaMu.Lock()
	if !q.released {
		q.srv.reservedBytes -= q.reserved
		if q.srv.reservedBytes < 0 {
			q.srv.reservedBytes = 0
		}
		for rel := range q.tracked {
			delete(q.srv.activeTempEntries, rel)
		}
		q.tracked = nil
		q.reserved = 0
		q.released = true
	}
	q.srv.quotaMu.Unlock()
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
