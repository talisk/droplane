package model

import (
	"crypto/rand"
	"encoding/base32"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Kind identifies the distribution artifact type and installation flow.
type Kind string

const (
	KindWeb           Kind = "web"
	KindAndroid       Kind = "android"
	KindIOSAdHoc      Kind = "ios-adhoc"
	KindIOSTrollStore Kind = "ios-trollstore"
	KindIOSTestFlight Kind = "ios-testflight"
)

// ValidKind reports whether k is one of the supported Droplane release kinds.
func ValidKind(k Kind) bool {
	switch k {
	case KindWeb, KindAndroid, KindIOSAdHoc, KindIOSTrollStore, KindIOSTestFlight:
		return true
	default:
		return false
	}
}

// Label returns a human-readable platform label.
func (k Kind) Label() string {
	switch k {
	case KindWeb:
		return "Web Preview"
	case KindAndroid:
		return "Android APK"
	case KindIOSAdHoc:
		return "iOS Ad-Hoc"
	case KindIOSTrollStore:
		return "iOS TrollStore"
	case KindIOSTestFlight:
		return "iOS TestFlight"
	default:
		return string(k)
	}
}

// ReleaseMeta stores structured platform-specific metadata extracted from artifacts.
type ReleaseMeta struct {
	MinOSVersion              string     `json:"min_os_version,omitempty"`
	TargetSDK                 string     `json:"target_sdk,omitempty"`
	SignType                  string     `json:"sign_type,omitempty"`
	SignVerified              bool       `json:"sign_verified,omitempty"`
	SignDetail                string     `json:"sign_detail,omitempty"`
	TeamName                  string     `json:"team_name,omitempty"`
	ProfileName               string     `json:"profile_name,omitempty"`
	ProvisionExpiresAt        *time.Time `json:"provision_expires_at,omitempty"`
	ProvisionedDeviceCount    int        `json:"provisioned_device_count,omitempty"`
	ProvisionedDeviceSuffixes []string   `json:"provisioned_device_suffixes,omitempty"`
	WebEntryFile              string     `json:"web_entry_file,omitempty"`
	WebFileCount              int        `json:"web_file_count,omitempty"`
	SPAFallback               bool       `json:"spa_fallback,omitempty"`
	TFStatus                  string     `json:"tf_status,omitempty"`
}

// Release represents a published artifact acceptance record.
type Release struct {
	Token         string      `json:"token"`
	OwnerID       string      `json:"-"`
	AppSlug       string      `json:"app_slug"`
	AppName       string      `json:"app_name"`
	Kind          Kind        `json:"kind"`
	Version       string      `json:"version,omitempty"`
	BuildNumber   string      `json:"build_number,omitempty"`
	BundleID      string      `json:"bundle_id,omitempty"`
	Channel       string      `json:"channel,omitempty"`
	Notes         string      `json:"notes,omitempty"`
	CommitSHA     string      `json:"commit_sha,omitempty"`
	Branch        string      `json:"branch,omitempty"`
	FileName      string      `json:"file_name,omitempty"`
	FileSize      int64       `json:"file_size"`
	SHA256        string      `json:"sha256,omitempty"`
	HasIcon       bool        `json:"has_icon"`
	ExternalURL   string      `json:"external_url,omitempty"`
	Meta          ReleaseMeta `json:"meta"`
	DownloadCount int64       `json:"download_count"`
	CreatedAt     time.Time   `json:"created_at"`
	ExpiresAt     *time.Time  `json:"expires_at,omitempty"`
	RevokedAt     *time.Time  `json:"revoked_at,omitempty"`
}

// IsActive returns true when the release is neither revoked nor expired at now.
func (r *Release) IsActive(now time.Time) bool {
	if r.RevokedAt != nil {
		return false
	}
	if r.ExpiresAt != nil && !r.ExpiresAt.After(now) {
		return false
	}
	return true
}

// ReleaseURLs holds computed public URLs for a release.
type ReleaseURLs struct {
	LandingURL      string `json:"landing_url"`
	InstallURL      string `json:"install_url"`
	DownloadURL     string `json:"download_url,omitempty"`
	ManifestURL     string `json:"manifest_url,omitempty"`
	WebPreviewURL   string `json:"web_preview_url,omitempty"`
	QRPNGURL        string `json:"qr_png_url"`
	QRSVGURL        string `json:"qr_svg_url"`
	QRInstallPNGURL string `json:"qr_install_png_url,omitempty"`
	QRInstallSVGURL string `json:"qr_install_svg_url,omitempty"`
	IconURL         string `json:"icon_url,omitempty"`
}

// ReleaseResponse is the API representation combining a Release with its computed URLs.
type ReleaseResponse struct {
	Release
	URLs ReleaseURLs `json:"urls"`
}

// ReleaseGroup aggregates multiple platform/mode releases (e.g. Web + Android + iOS Ad-Hoc/TestFlight/TrollStore)
// under one smart-routing landing page (/g/<token>) and universal QR code (/qg/<token>.png).
type ReleaseGroup struct {
	Token         string     `json:"token"`
	OwnerID       string     `json:"-"`
	AppSlug       string     `json:"app_slug"`
	AppName       string     `json:"app_name"`
	Version       string     `json:"version,omitempty"`
	Notes         string     `json:"notes,omitempty"`
	ReleaseTokens []string   `json:"release_tokens"`
	CreatedAt     time.Time  `json:"created_at"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
	RevokedAt     *time.Time `json:"revoked_at,omitempty"`
}

// IsActive reports whether the release group has not been revoked or expired.
func (g *ReleaseGroup) IsActive(now time.Time) bool {
	if g.RevokedAt != nil {
		return false
	}
	if g.ExpiresAt != nil && !g.ExpiresAt.After(now) {
		return false
	}
	return true
}

// GroupURLs holds computed public URLs for a ReleaseGroup.
type GroupURLs struct {
	GroupURL string `json:"group_url"`
	QRPNGURL string `json:"qr_png_url"`
	QRSVGURL string `json:"qr_svg_url"`
}

// ReleaseGroupResponse combines a ReleaseGroup with its URLs and resolved child releases.
type ReleaseGroupResponse struct {
	ReleaseGroup
	URLs     GroupURLs         `json:"urls"`
	Releases []ReleaseResponse `json:"releases"`
}

// BuildGroupURLs derives public URLs for a ReleaseGroup.
func BuildGroupURLs(token, baseURL string) GroupURLs {
	base := strings.TrimRight(baseURL, "/")
	return GroupURLs{
		GroupURL: fmt.Sprintf("%s/g/%s", base, token),
		QRPNGURL: fmt.Sprintf("%s/qg/%s.png", base, token),
		QRSVGURL: fmt.Sprintf("%s/qg/%s.svg", base, token),
	}
}

// BuildURLs derives all public endpoints for a release.
func BuildURLs(r *Release, baseURL, previewDomain string) ReleaseURLs {
	base := strings.TrimRight(baseURL, "/")
	u := ReleaseURLs{
		LandingURL: fmt.Sprintf("%s/r/%s", base, r.Token),
		QRPNGURL:   fmt.Sprintf("%s/q/%s.png", base, r.Token),
		QRSVGURL:   fmt.Sprintf("%s/q/%s.svg", base, r.Token),
	}
	if r.HasIcon {
		u.IconURL = fmt.Sprintf("%s/i/%s", base, r.Token)
	}
	if r.FileName != "" && r.Kind != KindWeb && r.Kind != KindIOSTestFlight {
		u.DownloadURL = fmt.Sprintf("%s/d/%s/%s", base, r.Token, url.PathEscape(r.FileName))
	}

	switch r.Kind {
	case KindWeb:
		if pd := strings.TrimSpace(strings.TrimPrefix(previewDomain, "*.")); pd != "" {
			scheme := "https"
			if parsed, err := url.Parse(base); err == nil && parsed.Scheme != "" {
				scheme = parsed.Scheme
			}
			u.WebPreviewURL = fmt.Sprintf("%s://%s.%s/", scheme, r.Token, pd)
		} else {
			u.WebPreviewURL = fmt.Sprintf("%s/w/%s/", base, r.Token)
		}
		u.InstallURL = u.WebPreviewURL
	case KindAndroid:
		u.InstallURL = u.DownloadURL
	case KindIOSAdHoc:
		u.ManifestURL = fmt.Sprintf("%s/m/%s/manifest.plist", base, r.Token)
		u.InstallURL = "itms-services://?action=download-manifest&url=" + url.QueryEscape(u.ManifestURL)
	case KindIOSTrollStore:
		u.InstallURL = "apple-magnifier://install?url=" + url.QueryEscape(u.DownloadURL)
	case KindIOSTestFlight:
		if ValidateTestFlightURL(r.ExternalURL) == nil {
			u.InstallURL = strings.TrimSpace(r.ExternalURL)
		}
	}
	if u.InstallURL != "" {
		u.QRInstallPNGURL = u.QRPNGURL + "?target=install"
		u.QRInstallSVGURL = u.QRSVGURL + "?target=install"
	}
	return u
}

var (
	tokenRe        = regexp.MustCompile(`^[a-z0-9]{16,40}$`)
	slugRe         = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	tfJoinPathRe   = regexp.MustCompile(`^/join/[A-Za-z0-9_-]{6,64}/?$`)
	tfInvitePathRe = regexp.MustCompile(`^/v1/invite/[A-Za-z0-9._-]{6,128}/?$`)
)

// ValidateTestFlightURL ensures TestFlight external URLs strictly point to official Apple TestFlight invite URLs.
func ValidateTestFlightURL(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsAny(trimmed, "\r\n\t ") {
		return fmt.Errorf("external_url must be a valid Apple TestFlight URL (https://testflight.apple.com/join/...)")
	}
	u, err := url.Parse(trimmed)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.User != nil || u.Host == "" || u.Fragment != "" {
		return fmt.Errorf("external_url must be a valid Apple TestFlight URL (https://testflight.apple.com/join/...)")
	}
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if host != "testflight.apple.com" || (port != "" && port != "443") {
		return fmt.Errorf("external_url host must be testflight.apple.com")
	}
	if !tfJoinPathRe.MatchString(u.Path) && !tfInvitePathRe.MatchString(u.Path) {
		return fmt.Errorf("external_url path must be a valid TestFlight invite path (/join/<code>)")
	}
	return nil
}

// GenerateToken returns a cryptographically random 26-character lowercase base32 token
// (128 bits of random entropy), safe for both URL paths and case-insensitive DNS subdomains.
func GenerateToken() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("generate random token: %w", err)
	}
	enc := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(buf[:])
	return strings.ToLower(enc), nil
}

// NormalizeToken lowercases and validates a release token.
func NormalizeToken(raw string) (string, bool) {
	t := strings.ToLower(strings.TrimSpace(raw))
	return t, tokenRe.MatchString(t)
}

// NormalizeSlug cleans and validates an app slug.
func NormalizeSlug(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.ReplaceAll(s, " ", "-")
	s = strings.ReplaceAll(s, "/", "-")
	if s == "" {
		return "default", nil
	}
	if !slugRe.MatchString(s) {
		return "", fmt.Errorf("invalid app slug %q: must match %s", raw, slugRe.String())
	}
	return s, nil
}
