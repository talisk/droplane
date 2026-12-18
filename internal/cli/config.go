package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/BurntSushi/toml"
	"gopkg.in/yaml.v3"
)

// GlobalConfig is stored privately at ~/.config/droplane/config.toml (mode 0600).
type GlobalConfig struct {
	Server     string    `toml:"server"`
	Token      string    `toml:"token"`
	DefaultTTL string    `toml:"default_ttl"`
	IOS        IOSConfig `toml:"ios"`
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

// LoadGlobalConfig loads ~/.config/droplane/config.toml and applies DROPLANE_* env overrides.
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

	if v := strings.TrimSpace(os.Getenv("DROPLANE_SERVER")); v != "" {
		cfg.Server = v
	}
	if v := strings.TrimSpace(os.Getenv("DROPLANE_TOKEN")); v != "" {
		cfg.Token = v
	}
	if v := strings.TrimSpace(os.Getenv("DROPLANE_DEFAULT_TTL")); v != "" {
		cfg.DefaultTTL = v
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
server = "https://drop.example.com"
token = "replace-with-your-upload-or-admin-token"
default_ttl = "7d"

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
