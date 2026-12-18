package artifact

import (
	"archive/zip"
	"bytes"
	"fmt"
	"image/png"
	"io"
	"path"
	"strings"
	"time"

	"howett.net/plist"
)

// IPAInfo holds metadata extracted from an iOS .ipa or TrollStore .tipa package.
type IPAInfo struct {
	AppName                   string
	BundleID                  string
	Version                   string
	BuildNumber               string
	MinOSVersion              string
	SignType                  string // ad-hoc, enterprise, development, app-store, unsigned
	TeamName                  string
	ProfileName               string
	ProvisionExpiresAt        *time.Time
	ProvisionedDeviceCount    int
	ProvisionedDeviceSuffixes []string
	IconPNG                   []byte
}

type ipaInfoPlist struct {
	CFBundleDisplayName        string `plist:"CFBundleDisplayName"`
	CFBundleName               string `plist:"CFBundleName"`
	CFBundleIdentifier         string `plist:"CFBundleIdentifier"`
	CFBundleShortVersionString string `plist:"CFBundleShortVersionString"`
	CFBundleVersion            string `plist:"CFBundleVersion"`
	MinimumOSVersion           string `plist:"MinimumOSVersion"`
	CFBundleIcons              struct {
		CFBundlePrimaryIcon struct {
			CFBundleIconFiles []string `plist:"CFBundleIconFiles"`
			CFBundleIconName  string   `plist:"CFBundleIconName"`
		} `plist:"CFBundlePrimaryIcon"`
	} `plist:"CFBundleIcons"`
	CFBundleIconFiles []string `plist:"CFBundleIconFiles"`
}

type mobileProvisionPlist struct {
	Name                 string         `plist:"Name"`
	TeamName             string         `plist:"TeamName"`
	ExpirationDate       time.Time      `plist:"ExpirationDate"`
	ProvisionsAllDevices bool           `plist:"ProvisionsAllDevices"`
	ProvisionedDevices   []string       `plist:"ProvisionedDevices"`
	Entitlements         map[string]any `plist:"Entitlements"`
}

// ParseIPA reads Info.plist, embedded.mobileprovision, and optional app icon from an IPA/TIPA.
func ParseIPA(ipaPath string) (*IPAInfo, error) {
	zr, err := zip.OpenReader(ipaPath)
	if err != nil {
		return nil, fmt.Errorf("open ipa archive: %w", err)
	}
	defer zr.Close()

	var (
		appDir          string
		infoFile        *zip.File
		provisionFile   *zip.File
		pngCandidates   []*zip.File
	)

	for _, f := range zr.File {
		name := strings.TrimPrefix(path.Clean(strings.ReplaceAll(f.Name, "\\", "/")), "./")
		parts := strings.Split(name, "/")
		// Main app bundle always sits at Payload/<Name>.app/
		if len(parts) == 3 && parts[0] == "Payload" && strings.HasSuffix(parts[1], ".app") {
			if parts[2] == "Info.plist" {
				appDir = parts[0] + "/" + parts[1] + "/"
				infoFile = f
			} else if parts[2] == "embedded.mobileprovision" {
				provisionFile = f
			} else if strings.HasSuffix(strings.ToLower(parts[2]), ".png") {
				pngCandidates = append(pngCandidates, f)
			}
		}
	}

	if infoFile == nil {
		return nil, fmt.Errorf("invalid ipa: Payload/*.app/Info.plist not found")
	}

	infoBytes, err := readZipFileLimited(infoFile, 4<<20)
	if err != nil {
		return nil, fmt.Errorf("read Info.plist: %w", err)
	}

	var parsed ipaInfoPlist
	if _, err := plist.Unmarshal(infoBytes, &parsed); err != nil {
		return nil, fmt.Errorf("parse Info.plist: %w", err)
	}

	appName := strings.TrimSpace(parsed.CFBundleDisplayName)
	if appName == "" {
		appName = strings.TrimSpace(parsed.CFBundleName)
	}
	if appName == "" {
		appName = strings.TrimSuffix(strings.TrimPrefix(appDir, "Payload/"), ".app/")
	}

	out := &IPAInfo{
		AppName:      appName,
		BundleID:     strings.TrimSpace(parsed.CFBundleIdentifier),
		Version:      strings.TrimSpace(parsed.CFBundleShortVersionString),
		BuildNumber:  strings.TrimSpace(parsed.CFBundleVersion),
		MinOSVersion: strings.TrimSpace(parsed.MinimumOSVersion),
		SignType:     "unsigned",
	}

	if provisionFile != nil {
		provBytes, err := readZipFileLimited(provisionFile, 4<<20)
		if err == nil {
			if prov, err := ParseMobileProvision(provBytes); err == nil {
				out.TeamName = prov.TeamName
				out.ProfileName = prov.Name
				if !prov.ExpirationDate.IsZero() {
					exp := prov.ExpirationDate.UTC()
					out.ProvisionExpiresAt = &exp
				}
				out.ProvisionedDeviceCount = len(prov.ProvisionedDevices)
				out.ProvisionedDeviceSuffixes = maskDeviceUDIDs(prov.ProvisionedDevices, 100)
				out.SignType = classifyProvision(prov)
			}
		}
	}

	// Best-effort standard PNG icon extraction.
	iconPrefixes := append([]string{}, parsed.CFBundleIcons.CFBundlePrimaryIcon.CFBundleIconFiles...)
	if parsed.CFBundleIcons.CFBundlePrimaryIcon.CFBundleIconName != "" {
		iconPrefixes = append(iconPrefixes, parsed.CFBundleIcons.CFBundlePrimaryIcon.CFBundleIconName)
	}
	iconPrefixes = append(iconPrefixes, parsed.CFBundleIconFiles...)
	out.IconPNG = extractBestIPAIcon(pngCandidates, iconPrefixes)

	return out, nil
}

// ParseMobileProvision extracts and decodes the XML plist embedded in a CMS/PKCS#7 .mobileprovision file.
func ParseMobileProvision(raw []byte) (*mobileProvisionPlist, error) {
	start := bytes.Index(raw, []byte("<?xml"))
	if start < 0 {
		start = bytes.Index(raw, []byte("<plist"))
	}
	end := bytes.Index(raw, []byte("</plist>"))
	if start < 0 || end < 0 || end <= start {
		return nil, fmt.Errorf("plist block not found in mobileprovision")
	}
	xmlBlock := raw[start : end+len("</plist>")]
	var prov mobileProvisionPlist
	if _, err := plist.Unmarshal(xmlBlock, &prov); err != nil {
		return nil, fmt.Errorf("decode mobileprovision plist: %w", err)
	}
	return &prov, nil
}

func classifyProvision(p *mobileProvisionPlist) string {
	if p.ProvisionsAllDevices {
		return "enterprise"
	}
	if len(p.ProvisionedDevices) > 0 {
		if v, ok := p.Entitlements["get-task-allow"].(bool); ok && v {
			return "development"
		}
		return "ad-hoc"
	}
	return "app-store"
}

func maskDeviceUDIDs(udids []string, maxCount int) []string {
	if len(udids) == 0 {
		return nil
	}
	limit := len(udids)
	if maxCount > 0 && limit > maxCount {
		limit = maxCount
	}
	out := make([]string, 0, limit)
	for _, u := range udids[:limit] {
		u = strings.TrimSpace(u)
		if len(u) >= 4 {
			out = append(out, "…"+strings.ToUpper(u[len(u)-4:]))
		}
	}
	return out
}

func extractBestIPAIcon(candidates []*zip.File, prefixes []string) []byte {
	var best []byte
	for _, f := range candidates {
		base := path.Base(f.Name)
		matched := len(prefixes) == 0 && strings.Contains(strings.ToLower(base), "appicon")
		for _, p := range prefixes {
			if p != "" && strings.HasPrefix(base, p) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		data, err := readZipFileLimited(f, 2<<20)
		if err != nil {
			continue
		}
		// Only accept standard web-renderable PNGs (skip Apple CgBI crushed PNGs gracefully).
		if _, err := png.DecodeConfig(bytes.NewReader(data)); err != nil {
			continue
		}
		if len(data) > len(best) {
			best = data
		}
	}
	return best
}

func readZipFileLimited(f *zip.File, max int64) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("zip member %s exceeds size limit (%d bytes)", f.Name, max)
	}
	return data, nil
}
