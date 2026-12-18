package server

import (
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/talisk/droplane/internal/auth"
	"github.com/talisk/droplane/internal/signer"
)

// Config controls the Droplane HTTP server runtime.
type Config struct {
	ListenAddr           string
	BaseURL              string // e.g. https://drop.example.com
	PreviewDomain        string // optional wildcard domain for web previews, e.g. p.example.com
	DataDir              string
	AdminToken           string   // required: full API + fallback Admin UI access
	UploadTokens         []string // optional: upload-only Bearer tokens
	AdminUsername        string   // optional: bootstrap standalone admin username
	AdminPassword        string   // optional: bootstrap plaintext password (hashed on first start)
	AdminPasswordHash    string   // optional: bootstrap PHC hash ($pbkdf2-sha256$...)
	AdminAllowTokenLogin *bool    // optional env override: allow/disallow DROPLANE_ADMIN_TOKEN web login
	AdminSessionTTL      time.Duration
	TrustProxyHeaders    *bool // optional: trust X-Forwarded-For/X-Real-IP (default true on loopback)
	OIDC                 auth.OIDCConfig
	DefaultTTL           time.Duration
	MaxUploadBytes       int64
	MaxWebExtractSize    int64
	MaxWebFiles          int
	MaxStorageBytes      int64
	MaxReleasesPerApp    int
	GCInterval           time.Duration
	WebhookURL           string
	BarkURL              string
	ZSign                signer.ZSignConfig
	Version              string
	Commit               string
}

// DefaultConfig loads sensible defaults and environment overrides.
func DefaultConfig() Config {
	baseURL := strings.TrimRight(envOr("DROPLANE_BASE_URL", "http://127.0.0.1:8090"), "/")
	oidcRedirect := strings.TrimSpace(os.Getenv("DROPLANE_OIDC_REDIRECT_URL"))
	cfg := Config{
		ListenAddr:           envOr("DROPLANE_LISTEN", "127.0.0.1:8090"),
		BaseURL:              baseURL,
		PreviewDomain:        normalizePreviewDomain(os.Getenv("DROPLANE_PREVIEW_DOMAIN")),
		DataDir:              envOr("DROPLANE_DATA_DIR", "./data"),
		AdminToken:           strings.TrimSpace(os.Getenv("DROPLANE_ADMIN_TOKEN")),
		UploadTokens:         splitCSV(os.Getenv("DROPLANE_UPLOAD_TOKENS")),
		AdminUsername:        strings.TrimSpace(os.Getenv("DROPLANE_ADMIN_USERNAME")),
		AdminPassword:        os.Getenv("DROPLANE_ADMIN_PASSWORD"),
		AdminPasswordHash:    strings.TrimSpace(os.Getenv("DROPLANE_ADMIN_PASSWORD_HASH")),
		AdminAllowTokenLogin: parseOptionalBoolEnv("DROPLANE_ADMIN_ALLOW_TOKEN_LOGIN"),
		AdminSessionTTL:      parseDurationEnv("DROPLANE_ADMIN_SESSION_TTL", 7*24*time.Hour),
		TrustProxyHeaders:    parseOptionalBoolEnv("DROPLANE_TRUST_PROXY"),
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
			AutoRedirect:    parseBoolEnv("DROPLANE_OIDC_AUTO_REDIRECT", false),
			CAFile:          strings.TrimSpace(os.Getenv("DROPLANE_OIDC_CA_FILE")),
		},
		DefaultTTL:        parseDurationEnv("DROPLANE_DEFAULT_TTL", 7*24*time.Hour),
		MaxUploadBytes:    parseInt64Env("DROPLANE_MAX_UPLOAD_MB", 512) << 20,
		MaxWebExtractSize: parseInt64Env("DROPLANE_MAX_WEB_MB", 256) << 20,
		MaxWebFiles:       int(parseInt64Env("DROPLANE_MAX_WEB_FILES", 5000)),
		MaxStorageBytes:   parseInt64Env("DROPLANE_MAX_STORAGE_GB", 15) << 30,
		MaxReleasesPerApp: int(parseInt64Env("DROPLANE_MAX_RELEASES_PER_APP", 20)),
		GCInterval:        parseDurationEnv("DROPLANE_GC_INTERVAL", 10*time.Minute),
		WebhookURL:        strings.TrimSpace(os.Getenv("DROPLANE_WEBHOOK_URL")),
		BarkURL:           strings.TrimSpace(os.Getenv("DROPLANE_BARK_URL")),
		ZSign: signer.ZSignConfig{
			BinaryPath:    envOr("DROPLANE_ZSIGN_BIN", "zsign"),
			P12Path:       strings.TrimSpace(os.Getenv("DROPLANE_ZSIGN_P12")),
			P12Password:   os.Getenv("DROPLANE_ZSIGN_P12_PASSWORD"),
			ProvisionPath: strings.TrimSpace(os.Getenv("DROPLANE_ZSIGN_PROVISION")),
		},
	}
	return cfg
}

// Validate checks required server configuration before startup.
func (c Config) Validate() error {
	if len(c.AdminToken) < 16 {
		return fmt.Errorf("DROPLANE_ADMIN_TOKEN must be set and at least 16 characters")
	}
	if c.BaseURL == "" {
		return fmt.Errorf("DROPLANE_BASE_URL is required")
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
	if c.OIDC.Enabled() {
		parsed, err := url.Parse(strings.TrimSpace(c.OIDC.Issuer))
		if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
			return fmt.Errorf("DROPLANE_OIDC_ISSUER must be a valid http(s) URL")
		}
	}
	return nil
}

func normalizePreviewDomain(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimSuffix(s, ".")
	return s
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

func parseBoolEnv(key string, fallback bool) bool {
	if p := parseOptionalBoolEnv(key); p != nil {
		return *p
	}
	return fallback
}

func parseOptionalBoolEnv(key string) *bool {
	raw := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	if raw == "" {
		return nil
	}
	switch raw {
	case "1", "true", "yes", "on":
		v := true
		return &v
	case "0", "false", "no", "off":
		v := false
		return &v
	default:
		return nil
	}
}

func parseInt64Env(key string, fallback int64) int64 {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v < 0 {
		return fallback
	}
	return v
}

func parseDurationEnv(key string, fallback time.Duration) time.Duration {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	d, err := ParseHumanDuration(raw)
	if err != nil {
		return fallback
	}
	return d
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
		days, err := strconv.Atoi(numStr)
		if err != nil || days < 0 {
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
