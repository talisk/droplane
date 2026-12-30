package server

import (
	"crypto/subtle"
	"fmt"
	"math"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/talisk/droplane/internal/artifact"
	"github.com/talisk/droplane/internal/auth"
	"github.com/talisk/droplane/internal/model"
	"github.com/talisk/droplane/internal/signer"
)

// Config controls the Droplane HTTP server runtime.
type Config struct {
	ListenAddr             string
	BaseURL                string // e.g. https://drop.example.com
	PreviewDomain          string // optional wildcard domain for web previews, e.g. p.example.com
	DataDir                string
	AdminToken             string   // required: full API + fallback Admin UI access
	UploadTokens           []string // optional: upload tokens (supports "app1+app2:secret" scoping or unscoped "secret")
	SignTokens             []string // optional: dedicated tokens authorized for server-side zsign re-signing
	RequireSignToken       bool     // deny server-side re-signing with the general admin API token
	AllowTrollStore        *bool    // nil preserves support for new TrollStore releases and groups
	DataEncryptionKey      string   // optional: independent key for encrypting TOTP seeds at rest (defaults to AdminToken)
	AdminUsername          string   // optional: bootstrap standalone admin username
	AdminPassword          string   // optional: bootstrap plaintext password (hashed on first start)
	AdminPasswordHash      string   // optional: bootstrap PHC hash ($pbkdf2-sha256$...)
	AdminAllowTokenLogin   *bool    // optional env override: allow/disallow DROPLANE_ADMIN_TOKEN web login
	AdminOIDCOnly          bool     // optional: enforce OIDC-only web login and disable local/token web auth & online local account edits
	AdminSessionTTL        time.Duration
	TrustProxyHeaders      *bool    // optional: trust X-Forwarded-For/X-Real-IP from trusted proxy peers
	TrustedProxyCIDRs      []string // optional: explicit proxy peer IPs/CIDRs whose forwarded headers are trusted
	OIDC                   auth.OIDCConfig
	DefaultTTL             time.Duration
	MaxUploadBytes         int64
	MaxWebExtractSize      int64
	MaxWebFiles            int
	MaxStorageBytes        int64
	MinFreeDiskBytes       int64 // optional volume free-space safety margin covering SQLite, WAL, and OS headroom
	MaxReleasesPerApp      int
	MaxConcurrentUploads   int
	GCInterval             time.Duration
	WebhookURL             string
	BarkURL                string
	ZSign                  signer.ZSignConfig
	APKSignerBin           string   // optional path to Android apksigner binary for cryptographic APK verification
	APKAllowedSignerSHA256 []string // optional allowlist of APK signer certificate SHA-256 digests
	APKRequireVerified     bool     // optional: reject APKs unless cryptographically verified via apksigner
	Version                string
	Commit                 string
	envParseErrors         []string // populated by DefaultConfig when security-sensitive env vars are malformed
}

// DefaultConfig loads sensible defaults and environment overrides.
func DefaultConfig() Config {
	var envErrs []string
	optBool := func(key string) *bool {
		v, err := parseStrictOptionalBoolEnv(key)
		if err != nil {
			envErrs = append(envErrs, err.Error())
			return nil
		}
		return v
	}
	reqBool := func(key string, fallback bool) bool {
		v, err := parseStrictOptionalBoolEnv(key)
		if err != nil {
			envErrs = append(envErrs, err.Error())
			return fallback
		}
		if v == nil {
			return fallback
		}
		return *v
	}

	// Validate before scaling to bytes or converting to the platform int.
	number := func(key string, fallback, max int64) int64 {
		raw := strings.TrimSpace(os.Getenv(key))
		if raw == "" {
			return fallback
		}
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || n < 0 || n > max {
			envErrs = append(envErrs, fmt.Sprintf("%s must be an integer between 0 and %d", key, max))
			return fallback
		}
		return n
	}
	duration := func(key string, fallback time.Duration) time.Duration {
		raw := strings.TrimSpace(os.Getenv(key))
		if raw == "" {
			return fallback
		}
		d, err := ParseHumanDuration(raw)
		if err != nil || (key == "DROPLANE_ADMIN_SESSION_TTL" && d < time.Second) {
			envErrs = append(envErrs, "invalid duration for "+key)
			return fallback
		}
		return d
	}
	baseURL := envOr("DROPLANE_BASE_URL", "http://127.0.0.1:8090")
	oidcRedirect := strings.TrimSpace(os.Getenv("DROPLANE_OIDC_REDIRECT_URL"))
	appBundles, abErr := parseAppBundlesMap(os.Getenv("DROPLANE_ZSIGN_APP_BUNDLES"))
	if abErr != nil {
		envErrs = append(envErrs, abErr.Error())
	}

	cfg := Config{
		ListenAddr:           envOr("DROPLANE_LISTEN", "127.0.0.1:8090"),
		BaseURL:              baseURL,
		PreviewDomain:        normalizePreviewDomain(os.Getenv("DROPLANE_PREVIEW_DOMAIN")),
		DataDir:              envOr("DROPLANE_DATA_DIR", "./data"),
		AdminToken:           strings.TrimSpace(os.Getenv("DROPLANE_ADMIN_TOKEN")),
		UploadTokens:         splitCSV(os.Getenv("DROPLANE_UPLOAD_TOKENS")),
		SignTokens:           splitCSV(os.Getenv("DROPLANE_SIGN_TOKENS")),
		RequireSignToken:     reqBool("DROPLANE_ZSIGN_REQUIRE_SIGN_TOKEN", false),
		AllowTrollStore:      optBool("DROPLANE_ALLOW_TROLLSTORE"),
		DataEncryptionKey:    strings.TrimSpace(os.Getenv("DROPLANE_DATA_ENCRYPTION_KEY")),
		AdminUsername:        strings.TrimSpace(os.Getenv("DROPLANE_ADMIN_USERNAME")),
		AdminPassword:        os.Getenv("DROPLANE_ADMIN_PASSWORD"),
		AdminPasswordHash:    strings.TrimSpace(os.Getenv("DROPLANE_ADMIN_PASSWORD_HASH")),
		AdminAllowTokenLogin: optBool("DROPLANE_ADMIN_ALLOW_TOKEN_LOGIN"),
		AdminOIDCOnly:        reqBool("DROPLANE_ADMIN_OIDC_ONLY", false),
		AdminSessionTTL:      duration("DROPLANE_ADMIN_SESSION_TTL", 7*24*time.Hour),
		TrustProxyHeaders:    optBool("DROPLANE_TRUST_PROXY"),
		TrustedProxyCIDRs:    splitCSV(os.Getenv("DROPLANE_TRUSTED_PROXY_CIDRS")),
		OIDC: auth.OIDCConfig{
			Issuer:          strings.TrimSpace(os.Getenv("DROPLANE_OIDC_ISSUER")),
			ClientID:        strings.TrimSpace(os.Getenv("DROPLANE_OIDC_CLIENT_ID")),
			ClientSecret:    os.Getenv("DROPLANE_OIDC_CLIENT_SECRET"),
			RedirectURL:     oidcRedirect,
			DisplayName:     strings.TrimSpace(os.Getenv("DROPLANE_OIDC_DISPLAY_NAME")),
			Scopes:          splitSpacesOrCSV(os.Getenv("DROPLANE_OIDC_SCOPES")),
			AllowedEmails:   splitCSV(os.Getenv("DROPLANE_OIDC_ALLOWED_EMAILS")),
			AllowedSubjects: splitCSV(os.Getenv("DROPLANE_OIDC_ALLOWED_SUBJECTS")),
			AllowedGroups:   splitCSV(os.Getenv("DROPLANE_OIDC_ALLOWED_GROUPS")),
			AutoRedirect:    reqBool("DROPLANE_OIDC_AUTO_REDIRECT", false),
			CAFile:          strings.TrimSpace(os.Getenv("DROPLANE_OIDC_CA_FILE")),
		},
		DefaultTTL:             duration("DROPLANE_DEFAULT_TTL", 7*24*time.Hour),
		MaxUploadBytes:         number("DROPLANE_MAX_UPLOAD_MB", 512, (math.MaxInt64-maxMultipartOverheadBytes)>>20) << 20,
		MaxWebExtractSize:      number("DROPLANE_MAX_WEB_MB", 256, math.MaxInt64>>20) << 20,
		MaxWebFiles:            int(number("DROPLANE_MAX_WEB_FILES", 5000, math.MaxInt)),
		MaxStorageBytes:        number("DROPLANE_MAX_STORAGE_GB", 15, math.MaxInt64>>30) << 30,
		MinFreeDiskBytes:       number("DROPLANE_MIN_FREE_DISK_MB", 256, math.MaxInt64>>20) << 20,
		MaxReleasesPerApp:      int(number("DROPLANE_MAX_RELEASES_PER_APP", 20, math.MaxInt)),
		MaxConcurrentUploads:   int(number("DROPLANE_MAX_CONCURRENT_UPLOADS", 4, math.MaxInt)),
		GCInterval:             duration("DROPLANE_GC_INTERVAL", 10*time.Minute),
		WebhookURL:             strings.TrimSpace(os.Getenv("DROPLANE_WEBHOOK_URL")),
		BarkURL:                strings.TrimSpace(os.Getenv("DROPLANE_BARK_URL")),
		APKSignerBin:           strings.TrimSpace(os.Getenv("DROPLANE_APKSIGNER_BIN")),
		APKAllowedSignerSHA256: splitCSV(os.Getenv("DROPLANE_APK_ALLOWED_SIGNER_SHA256")),
		APKRequireVerified:     reqBool("DROPLANE_APK_REQUIRE_VERIFIED_SIGNATURE", false),
		ZSign: signer.ZSignConfig{
			BinaryPath:        envOr("DROPLANE_ZSIGN_BIN", "zsign"),
			P12Path:           strings.TrimSpace(os.Getenv("DROPLANE_ZSIGN_P12")),
			CertPath:          strings.TrimSpace(os.Getenv("DROPLANE_ZSIGN_CERT")),
			P12Password:       os.Getenv("DROPLANE_ZSIGN_P12_PASSWORD"),
			ProvisionPath:     strings.TrimSpace(os.Getenv("DROPLANE_ZSIGN_PROVISION")),
			AllowedApps:       splitCSV(os.Getenv("DROPLANE_ZSIGN_ALLOWED_APPS")),
			AllowedBundleIDs:  splitCSV(os.Getenv("DROPLANE_ZSIGN_ALLOWED_BUNDLE_IDS")),
			AllowedTeamIDs:    splitCSV(os.Getenv("DROPLANE_ZSIGN_ALLOWED_TEAM_IDS")),
			AllowedAppBundles: appBundles,
		},
		envParseErrors: envErrs,
	}
	return cfg
}

func (c Config) trollStoreAllowed() bool {
	return c.AllowTrollStore == nil || *c.AllowTrollStore
}

// Validate checks required server configuration before startup.
func (c Config) Validate() error {
	if len(c.envParseErrors) > 0 {
		return fmt.Errorf("invalid configuration: %s", strings.Join(c.envParseErrors, "; "))
	}
	if err := validateSecretToken("DROPLANE_ADMIN_TOKEN", c.AdminToken); err != nil {
		return err
	}
	seenSecrets := []string{c.AdminToken}
	if c.DataEncryptionKey != "" {
		if err := validateSecretToken("DROPLANE_DATA_ENCRYPTION_KEY", c.DataEncryptionKey); err != nil {
			return err
		}
		if subtle.ConstantTimeCompare([]byte(c.DataEncryptionKey), []byte(c.AdminToken)) == 1 {
			return fmt.Errorf("DROPLANE_DATA_ENCRYPTION_KEY must not reuse DROPLANE_ADMIN_TOKEN")
		}
		seenSecrets = append(seenSecrets, c.DataEncryptionKey)
	}

	checkTokenList := func(envName string, rawList []string) error {
		for idx, entry := range rawList {
			secret, _, err := parseScopedTokenEntry(entry)
			if err != nil {
				return fmt.Errorf("%s entry #%d: %w", envName, idx+1, err)
			}
			if err := validateSecretToken(fmt.Sprintf("%s entry #%d", envName, idx+1), secret); err != nil {
				return err
			}
			for _, existing := range seenSecrets {
				if subtle.ConstantTimeCompare([]byte(secret), []byte(existing)) == 1 {
					return fmt.Errorf("%s entry #%d must not reuse an existing or cross-role token", envName, idx+1)
				}
			}
			seenSecrets = append(seenSecrets, secret)
		}
		return nil
	}
	if err := checkTokenList("DROPLANE_UPLOAD_TOKENS", c.UploadTokens); err != nil {
		return err
	}
	if err := checkTokenList("DROPLANE_SIGN_TOKENS", c.SignTokens); err != nil {
		return err
	}

	if c.BaseURL == "" {
		return fmt.Errorf("DROPLANE_BASE_URL is required")
	}
	if err := validateTransportURL("DROPLANE_BASE_URL", c.BaseURL); err != nil {
		return err
	}
	if c.DataDir == "" {
		return fmt.Errorf("DROPLANE_DATA_DIR is required")
	}
	if pd := normalizePreviewDomain(c.PreviewDomain); pd != "" {
		if strings.ContainsAny(pd, "/: \t\r\n") {
			return fmt.Errorf("DROPLANE_PREVIEW_DOMAIN must be a bare DNS domain without scheme or port: %q", c.PreviewDomain)
		}
		if parsed, err := url.Parse(c.BaseURL); err == nil {
			baseHost := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
			if baseHost != "" && (baseHost == pd || strings.HasSuffix(baseHost, "."+pd)) {
				return fmt.Errorf("DROPLANE_PREVIEW_DOMAIN (%q) must not overlap DROPLANE_BASE_URL host (%q)", pd, baseHost)
			}
			if isExampleDomain(pd) && baseHost != "" && !isExampleDomain(baseHost) {
				return fmt.Errorf("DROPLANE_PREVIEW_DOMAIN (%q) appears to be a template placeholder; leave it empty for single-domain mode or set your real wildcard domain", pd)
			}
		}
	}
	if c.AdminPasswordHash != "" && !auth.IsValidPasswordHash(c.AdminPasswordHash) {
		return fmt.Errorf("DROPLANE_ADMIN_PASSWORD_HASH is not a valid $pbkdf2-sha256$ hash")
	}
	if c.AdminPassword != "" && len(c.AdminPassword) < 10 {
		return fmt.Errorf("DROPLANE_ADMIN_PASSWORD must be at least 10 characters")
	}
	if c.AdminUsername != "" {
		if _, err := auth.NormalizeUsername(c.AdminUsername); err != nil {
			return fmt.Errorf("DROPLANE_ADMIN_USERNAME: %w", err)
		}
	}
	if (strings.TrimSpace(c.OIDC.Issuer) != "") != (strings.TrimSpace(c.OIDC.ClientID) != "") {
		return fmt.Errorf("DROPLANE_OIDC_ISSUER and DROPLANE_OIDC_CLIENT_ID must both be set when enabling OIDC")
	}
	if c.AdminOIDCOnly {
		if !c.OIDC.Enabled() {
			return fmt.Errorf("DROPLANE_ADMIN_OIDC_ONLY requires DROPLANE_OIDC_ISSUER and DROPLANE_OIDC_CLIENT_ID")
		}
		if c.AdminAllowTokenLogin != nil && *c.AdminAllowTokenLogin {
			return fmt.Errorf("DROPLANE_ADMIN_OIDC_ONLY cannot be combined with DROPLANE_ADMIN_ALLOW_TOKEN_LOGIN=true")
		}
	}
	if c.OIDC.Enabled() {
		if err := auth.ValidateOIDCEndpointURL(c.OIDC.Issuer, false); err != nil {
			return fmt.Errorf("DROPLANE_OIDC_ISSUER: %w", err)
		}
		if strings.TrimSpace(c.OIDC.RedirectURL) != "" {
			if err := auth.ValidateOIDCEndpointURL(c.OIDC.RedirectURL, false); err != nil {
				return fmt.Errorf("DROPLANE_OIDC_REDIRECT_URL: %w", err)
			}
		}
	}
	if c.WebhookURL != "" {
		if err := validateTransportURL("DROPLANE_WEBHOOK_URL", c.WebhookURL); err != nil {
			return err
		}
	}
	if c.BarkURL != "" {
		if err := validateTransportURL("DROPLANE_BARK_URL", c.BarkURL); err != nil {
			return err
		}
	}
	if _, err := parseTrustedProxyCIDRs(c.TrustedProxyCIDRs); err != nil {
		return err
	}
	for idx, rawDigest := range c.APKAllowedSignerSHA256 {
		if _, err := artifact.NormalizeStrictSHA256Digest(rawDigest); err != nil {
			return fmt.Errorf("DROPLANE_APK_ALLOWED_SIGNER_SHA256 entry #%d: %w", idx+1, err)
		}
	}
	return nil
}

// validateSecretToken enforces minimum length, non-placeholder, and basic entropy constraints
// without ever embedding the raw token value in error messages.
func validateSecretToken(role, raw string) error {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return fmt.Errorf("%s must be set without leading/trailing whitespace", role)
	}
	minLen := 32
	// Existing TOTP seed keys must remain readable when rotating old API tokens.
	if role == "DROPLANE_DATA_ENCRYPTION_KEY" {
		minLen = 16
	}
	if len(raw) < minLen {
		return fmt.Errorf("%s must be at least %d characters", role, minLen)
	}
	for _, r := range raw {
		if r < 0x21 || r > 0x7e {
			return fmt.Errorf("%s contains invalid whitespace or control characters", role)
		}
	}
	if auth.IsSecretPlaceholder(raw) {
		return fmt.Errorf("%s appears to use a template placeholder value; generate a unique random secret", role)
	}
	distinct := make(map[byte]struct{}, 8)
	for i := 0; i < len(raw); i++ {
		distinct[raw[i]] = struct{}{}
	}
	if len(distinct) < 8 || strings.Contains((raw + raw)[1:2*len(raw)-1], raw) {
		return fmt.Errorf("%s has insufficient character diversity; generate a random secret", role)
	}
	return nil
}

// parseScopedTokenEntry parses either an unscoped "<secret>" or app-scoped "<app1>[+<app2>...]:<secret>".
func parseScopedTokenEntry(raw string) (secret string, allowedApps []string, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil, fmt.Errorf("empty token entry")
	}
	scopePart, secPart, hasColon := strings.Cut(trimmed, ":")
	if !hasColon {
		return trimmed, nil, nil
	}
	scopePart = strings.TrimSpace(scopePart)
	secPart = strings.TrimSpace(secPart)
	if scopePart == "" || secPart == "" {
		return "", nil, fmt.Errorf("invalid scoped token syntax (expected app1+app2:secret)")
	}
	for _, rawApp := range strings.Split(scopePart, "+") {
		rawApp = strings.TrimSpace(rawApp)
		if rawApp == "" {
			return "", nil, fmt.Errorf("empty app slug in token scope")
		}
		slug, normErr := model.NormalizeSlug(rawApp)
		if normErr != nil {
			return "", nil, fmt.Errorf("invalid app slug in token scope")
		}
		allowedApps = append(allowedApps, slug)
	}
	return secPart, allowedApps, nil
}

func validateTransportURL(name, raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" || u.User != nil {
		return fmt.Errorf("%s must be a valid http(s) URL", name)
	}
	if name == "DROPLANE_BASE_URL" {
		if (u.EscapedPath() != "" && u.EscapedPath() != "/") || strings.ContainsAny(raw, "?#") {
			return fmt.Errorf("%s must be an origin without path, query or fragment", name)
		}
		if strings.HasSuffix(u.Host, ":") {
			return fmt.Errorf("%s must have a valid port", name)
		}
		if port := u.Port(); port != "" {
			if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
				return fmt.Errorf("%s must have a valid port", name)
			}
		}
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
		return nil
	case "http":
		if !auth.IsLoopbackHost(u.Hostname()) {
			return fmt.Errorf("%s must use https for non-loopback hosts", name)
		}
		return nil
	default:
		return fmt.Errorf("%s must use https (or http only on loopback)", name)
	}
}

func parseTrustedProxyCIDRs(rawList []string) ([]netip.Prefix, error) {
	if len(rawList) == 0 {
		return nil, nil
	}
	out := make([]netip.Prefix, 0, len(rawList))
	for _, raw := range rawList {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("invalid DROPLANE_TRUSTED_PROXY_CIDRS entry %q: %w", s, err)
			}
			out = append(out, p.Masked())
		} else {
			ip, err := netip.ParseAddr(s)
			if err != nil {
				return nil, fmt.Errorf("invalid DROPLANE_TRUSTED_PROXY_CIDRS entry %q: %w", s, err)
			}
			ip = ip.Unmap()
			out = append(out, netip.PrefixFrom(ip, ip.BitLen()))
		}
	}
	return out, nil
}

func normalizePreviewDomain(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimSuffix(s, ".")
	return s
}

func isExampleDomain(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	return h == "example.com" || strings.HasSuffix(h, ".example.com")
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	var out []string
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func splitSpacesOrCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n'
	})
	var out []string
	for _, f := range fields {
		if t := strings.TrimSpace(f); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func parseStrictOptionalBoolEnv(key string) (*bool, error) {
	raw := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	if raw == "" {
		return nil, nil
	}
	switch raw {
	case "1", "true", "yes", "on":
		v := true
		return &v, nil
	case "0", "false", "no", "off":
		v := false
		return &v, nil
	default:
		return nil, fmt.Errorf("invalid boolean value for %s (expected true/false/1/0)", key)
	}
}

func parseAppBundlesMap(raw string) (map[string][]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	out := make(map[string][]string)
	for _, item := range splitCSV(raw) {
		appPart, bundlePart, ok := strings.Cut(item, "=")
		if !ok {
			return nil, fmt.Errorf("invalid DROPLANE_ZSIGN_APP_BUNDLES entry (expected app=bundle.pattern)")
		}
		slug, err := model.NormalizeSlug(appPart)
		if err != nil {
			return nil, fmt.Errorf("invalid app slug in DROPLANE_ZSIGN_APP_BUNDLES")
		}
		for _, bp := range strings.Split(bundlePart, "+") {
			bp = strings.TrimSpace(bp)
			if bp == "" {
				continue
			}
			out[slug] = append(out[slug], bp)
		}
		if len(out[slug]) == 0 {
			return nil, fmt.Errorf("empty bundle pattern in DROPLANE_ZSIGN_APP_BUNDLES")
		}
	}
	return out, nil
}

// ParseHumanDuration parses Go durations plus day suffixes like "7d" or "30d".
func ParseHumanDuration(s string) (time.Duration, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return 0, fmt.Errorf("empty duration")
	}
	if s == "never" || s == "0" {
		return 0, nil
	}
	if strings.HasSuffix(s, "d") {
		numStr := strings.TrimSuffix(s, "d")
		days, err := strconv.ParseInt(numStr, 10, 64)
		if err != nil || days < 0 || days > math.MaxInt64/int64(24*time.Hour) {
			return 0, fmt.Errorf("invalid day duration %q", s)
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("invalid duration %q", s)
	}
	return d, nil
}
