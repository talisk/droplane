package cli

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/BurntSushi/toml"
	"gopkg.in/yaml.v3"

	"github.com/talisk/droplane/internal/auth"
)

// GlobalConfig is stored privately at ~/.config/droplane/config.toml (mode 0600).
type GlobalConfig struct {
	Server      string    `toml:"server"`
	Token       string    `toml:"token"`
	TokenOrigin string    `toml:"-"` // canonical origin to which Token is bound
	DefaultTTL  string    `toml:"default_ttl"`
	CAFile      string    `toml:"ca_file"`
	IOS         IOSConfig `toml:"ios"`
}

// IOSConfig holds private local macOS signing defaults (never committed to repos).
type IOSConfig struct {
	TeamID          string `toml:"team_id"`
	SigningIdentity string `toml:"signing_identity"`
	AdHocProfile    string `toml:"adhoc_profile"`
	ASCKeyID        string `toml:"asc_key_id"`
	ASCIssuerID     string `toml:"asc_issuer_id"`
	ASCKeyPath      string `toml:"asc_key_path"`
}

// ProjectConfig is an optional non-sensitive .droplane.yaml inside any project root.
type ProjectConfig struct {
	App     string `yaml:"app"`
	AppName string `yaml:"app_name"`
	TTL     string `yaml:"ttl"`
	Channel string `yaml:"channel"`
	Web     struct {
		Dir         string `yaml:"dir"`
		BuildCmd    string `yaml:"build_cmd"`
		SPAFallback *bool  `yaml:"spa_fallback"`
	} `yaml:"web"`
	Android struct {
		APK      string `yaml:"apk"`
		BuildCmd string `yaml:"build_cmd"`
	} `yaml:"android"`
	IOS struct {
		Archive       string `yaml:"archive"`
		IPA           string `yaml:"ipa"`
		DefaultMode   string `yaml:"default_mode"` // adhoc, trollstore, testflight
		TestFlightURL string `yaml:"testflight_url"`
		Entitlements  string `yaml:"entitlements"`
	} `yaml:"ios"`
}

// DefaultConfigPath returns ~/.config/droplane/config.toml.
func DefaultConfigPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ".droplane-config.toml"
	}
	return filepath.Join(home, ".config", "droplane", "config.toml")
}

// CanonicalOrigin normalizes an http(s) URL into "scheme://host:port" for strict token binding.
func CanonicalOrigin(rawURL string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" || u.User != nil {
		return "", fmt.Errorf("invalid server URL %q", rawURL)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return "", fmt.Errorf("server URL must use https (or http on loopback): %q", rawURL)
	}
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return scheme + "://" + host + ":" + port, nil
}

// ValidateClientServerURL verifies the Droplane server URL uses HTTPS for all non-loopback hosts.
func ValidateClientServerURL(rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" || u.User != nil {
		return fmt.Errorf("invalid server URL %q", rawURL)
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
		return nil
	case "http":
		if !auth.IsLoopbackHost(u.Hostname()) {
			return fmt.Errorf("refusing insecure http:// server URL for non-loopback host %q; use https://", u.Host)
		}
		return nil
	default:
		return fmt.Errorf("unsupported server URL scheme %q (expected https)", u.Scheme)
	}
}

func isPlaceholderToken(tok string) bool {
	lower := strings.ToLower(strings.TrimSpace(tok))
	for _, pat := range []string{"replace-with", "replace_with", "changeme", "your-token", "your_token", "<token>", "placeholder"} {
		if strings.Contains(lower, pat) {
			return true
		}
	}
	return false
}

// ResolveServerAndToken validates server transport security and prevents silently sending
// a configured token to a different server origin when --server or DROPLANE_SERVER changes.
func ResolveServerAndToken(gcfg GlobalConfig, serverFlag, tokenFlag string) (string, string, error) {
	serverURL := strings.TrimRight(strings.TrimSpace(serverFlag), "/")
	if serverURL == "" {
		serverURL = strings.TrimRight(strings.TrimSpace(gcfg.Server), "/")
	}
	if serverURL == "" {
		return "", "", fmt.Errorf("--server (or ~/.config/droplane/config.toml) is required")
	}
	if err := ValidateClientServerURL(serverURL); err != nil {
		return "", "", err
	}
	targetOrigin, err := CanonicalOrigin(serverURL)
	if err != nil {
		return "", "", err
	}

	if tok := strings.TrimSpace(tokenFlag); tok != "" {
		if isPlaceholderToken(tok) {
			return "", "", fmt.Errorf("refusing placeholder token; provide a real Droplane token")
		}
		return serverURL, tok, nil
	}

	tok := strings.TrimSpace(gcfg.Token)
	if tok == "" {
		return "", "", fmt.Errorf("--token (or matching DROPLANE_TOKEN / ~/.config/droplane/config.toml) is required")
	}
	if isPlaceholderToken(tok) {
		return "", "", fmt.Errorf("configured token appears to be a placeholder; replace it with a real Droplane token")
	}
	if gcfg.TokenOrigin == "" {
		return "", "", fmt.Errorf("refusing to send implicit token without a bound server origin; set server in config/DROPLANE_SERVER or pass --token explicitly")
	}
	if gcfg.TokenOrigin != targetOrigin {
		return "", "", fmt.Errorf("refusing to send token bound to %s to a different server origin %s; pass --token explicitly", gcfg.TokenOrigin, targetOrigin)
	}
	return serverURL, tok, nil
}

// LoadGlobalConfig loads ~/.config/droplane/config.toml and applies DROPLANE_* env overrides
// while preserving strict origin binding for tokens loaded from config.toml.
func LoadGlobalConfig(path string) (GlobalConfig, error) {
	if path == "" {
		path = DefaultConfigPath()
	}
	var cfg GlobalConfig
	if data, err := os.ReadFile(path); err == nil {
		if _, err := toml.Decode(string(data), &cfg); err != nil {
			return cfg, fmt.Errorf("parse %s: %w", path, err)
		}
	} else if !os.IsNotExist(err) {
		return cfg, err
	}

	fileServer := strings.TrimRight(strings.TrimSpace(cfg.Server), "/")
	fileToken := strings.TrimSpace(cfg.Token)
	var fileOrigin string
	if fileServer != "" {
		if orig, err := CanonicalOrigin(fileServer); err == nil {
			fileOrigin = orig
		}
	}
	if fileToken != "" && fileOrigin != "" {
		cfg.TokenOrigin = fileOrigin
	}

	envServer := strings.TrimRight(strings.TrimSpace(os.Getenv("DROPLANE_SERVER")), "/")
	envToken := strings.TrimSpace(os.Getenv("DROPLANE_TOKEN"))

	if envServer != "" {
		cfg.Server = envServer
	}
	if envToken != "" {
		cfg.Token = envToken
		if orig, err := CanonicalOrigin(cfg.Server); err == nil {
			cfg.TokenOrigin = orig
		} else {
			cfg.TokenOrigin = ""
		}
	} else if envServer != "" && fileToken != "" {
		// DROPLANE_SERVER changed the target server without DROPLANE_TOKEN: only keep the file token
		// if the canonical origin matches the config file's server origin.
		if envOrig, err := CanonicalOrigin(envServer); err != nil || fileOrigin == "" || envOrig != fileOrigin {
			cfg.Token = ""
			cfg.TokenOrigin = fileOrigin
		}
	}

	if v := strings.TrimSpace(os.Getenv("DROPLANE_DEFAULT_TTL")); v != "" {
		cfg.DefaultTTL = v
	}
	if v := strings.TrimSpace(os.Getenv("DROPLANE_CA_FILE")); v != "" {
		cfg.CAFile = v
	}
	if v := strings.TrimSpace(os.Getenv("DROPLANE_IOS_TEAM_ID")); v != "" {
		cfg.IOS.TeamID = v
	}
	if v := strings.TrimSpace(os.Getenv("DROPLANE_IOS_IDENTITY")); v != "" {
		cfg.IOS.SigningIdentity = v
	}
	if v := strings.TrimSpace(os.Getenv("DROPLANE_IOS_ADHOC_PROFILE")); v != "" {
		cfg.IOS.AdHocProfile = v
	}
	if v := strings.TrimSpace(os.Getenv("DROPLANE_ASC_KEY_ID")); v != "" {
		cfg.IOS.ASCKeyID = v
	}
	if v := strings.TrimSpace(os.Getenv("DROPLANE_ASC_ISSUER_ID")); v != "" {
		cfg.IOS.ASCIssuerID = v
	}
	if v := strings.TrimSpace(os.Getenv("DROPLANE_ASC_KEY_PATH")); v != "" {
		cfg.IOS.ASCKeyPath = v
	}
	cfg.Server = strings.TrimRight(strings.TrimSpace(cfg.Server), "/")
	cfg.CAFile = expandHome(strings.TrimSpace(cfg.CAFile))
	cfg.IOS.AdHocProfile = expandHome(cfg.IOS.AdHocProfile)
	cfg.IOS.ASCKeyPath = expandHome(cfg.IOS.ASCKeyPath)
	return cfg, nil
}

// LoadProjectConfig reads optional .droplane.yaml from cwd.
func LoadProjectConfig(dir string) (ProjectConfig, string, error) {
	var cfg ProjectConfig
	for _, name := range []string{".droplane.yaml", ".droplane.yml"} {
		p := filepath.Join(dir, name)
		data, err := os.ReadFile(p)
		if err == nil {
			if err := yaml.Unmarshal(data, &cfg); err != nil {
				return cfg, p, fmt.Errorf("parse %s: %w", p, err)
			}
			return cfg, p, nil
		}
	}
	return cfg, "", nil
}

// WriteGlobalTemplate creates ~/.config/droplane/config.toml with strict 0600 permissions.
func WriteGlobalTemplate(path string, force bool) error {
	if path == "" {
		path = DefaultConfigPath()
	}
	if !force {
		if _, err := os.Stat(path); err == nil {
			return fmt.Errorf("%s already exists (use --force to overwrite)", path)
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	const tpl = `# Droplane local CLI configuration (keep mode 0600, never commit to Git)
server = "" # e.g. https://drop.example.com (HTTPS required for remote servers)
token = ""  # paste your upload-only or admin Bearer token here
default_ttl = "7d"
# Optional PEM root CA certificate for internal/self-signed HTTPS servers (or set DROPLANE_CA_FILE / SSL_CERT_FILE):
# ca_file = ""

[ios]
# Apple Developer Team ID (10 characters)
team_id = ""
# Optional for manual Ad-Hoc re-signing:
signing_identity = ""
adhoc_profile = ""
# App Store Connect API Key (for automated TestFlight upload & headless Xcode export):
asc_key_id = ""
asc_issuer_id = ""
asc_key_path = "" # e.g. ~/.appstoreconnect/private_keys/AuthKey_XXXXXXXXXX.p8
`
	return os.WriteFile(path, []byte(tpl), 0o600)
}

func expandHome(p string) string {
	if strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, p[2:])
		}
	}
	return p
}
