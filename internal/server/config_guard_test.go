package server

import (
	"strings"
	"testing"
	"time"

	"github.com/talisk/droplane/internal/auth"
)

func TestCredentialGuardsAcrossRoles(t *testing.T) {
	t.Parallel()
	cfg := Config{BaseURL: "https://drop.test", DataDir: t.TempDir(), AdminToken: "test-only-admin-0123456789abcdef"}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		"<random-48-hex-chars>", "random-48-hex-chars-" + strings.Repeat("abc", 5), testAdminToken + "<secret>",
		"aaaabbbbccccdddd", "aaaabbbbccccddddeeeeffffggggaaaa", strings.Repeat("abcdefgh", 4),
		"distinct-but-less-than-32-chars", "prefix-${DROPLANE_ADMIN_TOKEN}-suffix",
	} {
		for _, role := range []string{"ADMIN_TOKEN", "UPLOAD_TOKENS", "SIGN_TOKENS", "DATA_ENCRYPTION_KEY"} {
			c := cfg
			switch role {
			case "ADMIN_TOKEN":
				c.AdminToken = bad
			case "UPLOAD_TOKENS":
				c.UploadTokens = []string{"project:" + bad}
			case "SIGN_TOKENS":
				c.SignTokens = []string{"project+second:" + bad}
			case "DATA_ENCRYPTION_KEY":
				if bad == "distinct-but-less-than-32-chars" {
					continue
				}
				c.DataEncryptionKey = bad
			}
			if err := c.Validate(); err == nil || !strings.Contains(err.Error(), role) || strings.Contains(err.Error(), bad) {
				t.Fatalf("bad credential validation for %s: %v", role, err)
			}
		}
	}
}

func TestBaseURLIsAnOrigin(t *testing.T) {
	t.Parallel()
	cfg := Config{DataDir: t.TempDir(), AdminToken: "test-only-admin-0123456789abcdef", WebhookURL: "https://notify.test/hook?format=json"}
	for _, url := range []string{"https://drop.test/foo", "https://drop.test//", "https://drop.test/%2f", "https://drop.test/?", "https://drop.test#", "https://drop.test?x", "https://drop.test#x", "https://:443", "https://drop.test:65536", "https://drop.test:0", "https://drop.test:"} {
		cfg.BaseURL = url
		if s, err := New(cfg); err == nil {
			s.Close()
			t.Fatalf("accepted %s", url)
		} else if !strings.Contains(err.Error(), "DROPLANE_BASE_URL") {
			t.Fatal(err)
		}
	}
	for _, url := range []string{"https://drop.test/", "https://drop.test:443", "http://[::1]:8090/"} {
		cfg.BaseURL = url
		if err := cfg.Validate(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestInvalidLimitSettingsPreventStartup(t *testing.T) {
	t.Setenv("DROPLANE_ADMIN_TOKEN", "test-only-admin-0123456789abcdef")
	for key, val := range map[string]string{
		"DROPLANE_MAX_UPLOAD_MB": "8796093022208", "DROPLANE_MAX_WEB_MB": "12MB", "DROPLANE_MAX_STORAGE_GB": "17179869184",
		"DROPLANE_MIN_FREE_DISK_MB": "-1", "DROPLANE_MAX_CONCURRENT_UPLOADS": "bad", "DROPLANE_MAX_RELEASES_PER_APP": "-10",
		"DROPLANE_MAX_WEB_FILES": "99999999999999999999", "DROPLANE_GC_INTERVAL": "5 minutes",
		"DROPLANE_DEFAULT_TTL": "999999999d", "DROPLANE_ADMIN_SESSION_TTL": "never",
	} {
		t.Run(key, func(t *testing.T) {
			t.Setenv(key, val)
			if err := DefaultConfig().Validate(); err == nil || !strings.Contains(err.Error(), key) {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
	t.Setenv("DROPLANE_GC_INTERVAL", "0")
	t.Setenv("DROPLANE_MAX_STORAGE_GB", "0")
	t.Setenv("DROPLANE_DEFAULT_TTL", "1d")
	cfg := DefaultConfig()
	if err := cfg.Validate(); err != nil || cfg.DefaultTTL != 24*time.Hour || cfg.GCInterval != 0 || cfg.MaxStorageBytes != 0 {
		t.Fatalf("valid limits: %v", err)
	}
}

func TestOIDCStartupWarning(t *testing.T) {
	s, _ := newTestServer(t, func(c *Config) { c.OIDC = auth.OIDCConfig{ClientID: "droplane", Issuer: "https://idp.test"} })
	warns := func() bool { return strings.Contains(strings.Join(s.StartupWarnings(), " "), "no OIDC allowlist") }
	if !warns() {
		t.Fatal("unrestricted OIDC login requires a startup warning")
	}
	s.cfg.OIDC.AllowedGroups = []string{"admins"}
	if warns() {
		t.Fatal("unexpected warning with an allowlist")
	}
}
