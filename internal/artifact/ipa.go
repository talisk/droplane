package artifact

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
	"time"

	"howett.net/plist"
)

var (
	// Resource caps for IPA parsing (overridable in unit tests).
	maxIPAEntries            = 50_000
	maxIPAIconCandidates     = 16
	maxIPATotalIconReadBytes = int64(8 << 20) // 8 MiB cumulative cap across candidate icons
)

// IPAInfo holds metadata extracted from an iOS .ipa or TrollStore .tipa package.
type IPAInfo struct {
	AppName                   string
	BundleID                  string
	Version                   string
	BuildNumber               string
	MinOSVersion              string
	SignType                  string // ad-hoc, enterprise, development, app-store, unsigned
	SignVerified              bool
	SignDetail                string
	HasCodeSignature          bool
	ProvisionValid            bool
	ProvisionSHA256           string
	ProvisionAppID            string
	ProvisionTeamIDs          []string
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
	Name                        string         `plist:"Name"`
	TeamName                    string         `plist:"TeamName"`
	TeamIdentifier              []string       `plist:"TeamIdentifier"`
	ApplicationIdentifierPrefix []string       `plist:"ApplicationIdentifierPrefix"`
	DeveloperCertificates       [][]byte       `plist:"DeveloperCertificates"`
	ExpirationDate              time.Time      `plist:"ExpirationDate"`
	ProvisionsAllDevices        bool           `plist:"ProvisionsAllDevices"`
	ProvisionedDevices          []string       `plist:"ProvisionedDevices"`
	Entitlements                map[string]any `plist:"Entitlements"`
}

// ParseIPA reads Info.plist, embedded.mobileprovision, and optional app icon from an IPA/TIPA.
func ParseIPA(ipaPath string) (*IPAInfo, error) {
	zr, err := zip.OpenReader(ipaPath)
	if err != nil {
		return nil, fmt.Errorf("open ipa archive: %w", err)
	}
	defer zr.Close()

	if len(zr.File) > maxIPAEntries {
		return nil, fmt.Errorf("ipa archive exceeds max entry limit (%d > %d)", len(zr.File), maxIPAEntries)
	}

	var (
		appDir           string
		infoFile         *zip.File
		provisionFile    *zip.File
		hasCodeSignature bool
		pngCandidates    []*zip.File
	)

	for _, f := range zr.File {
		if f.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("invalid ipa: archive contains disallowed symlink %q", f.Name)
		}
		raw := strings.ReplaceAll(f.Name, "\\", "/")
		if strings.HasPrefix(raw, "/") || strings.Contains("/"+path.Clean(raw)+"/", "/../") {
			return nil, fmt.Errorf("invalid ipa: unsafe path %q", f.Name)
		}
		name := strings.TrimPrefix(path.Clean(raw), "./")
		parts := strings.Split(name, "/")
		// Main app bundle always sits at Payload/<Name>.app/
		if len(parts) >= 2 && parts[0] == "Payload" && strings.HasSuffix(parts[1], ".app") {
			curAppDir := parts[0] + "/" + parts[1] + "/"
			if appDir != "" && appDir != curAppDir {
				return nil, fmt.Errorf("invalid ipa: ambiguous archive contains multiple top-level .app bundles (%q and %q)", appDir, curAppDir)
			}
			appDir = curAppDir
			if len(parts) == 3 {
				if parts[2] == "Info.plist" {
					if infoFile != nil {
						return nil, fmt.Errorf("invalid ipa: duplicate main Info.plist entry")
					}
					infoFile = f
				} else if parts[2] == "embedded.mobileprovision" {
					if provisionFile != nil {
						return nil, fmt.Errorf("invalid ipa: duplicate embedded.mobileprovision entry")
					}
					provisionFile = f
				} else if strings.HasSuffix(strings.ToLower(parts[2]), ".png") {
					pngCandidates = append(pngCandidates, f)
				}
			} else if len(parts) == 4 && parts[2] == "_CodeSignature" && parts[3] == "CodeResources" {
				hasCodeSignature = true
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
		AppName:          appName,
		BundleID:         strings.TrimSpace(parsed.CFBundleIdentifier),
		Version:          strings.TrimSpace(parsed.CFBundleShortVersionString),
		BuildNumber:      strings.TrimSpace(parsed.CFBundleVersion),
		MinOSVersion:     strings.TrimSpace(parsed.MinimumOSVersion),
		SignType:         "unsigned",
		SignVerified:     false,
		SignDetail:       "no-profile-detected",
		HasCodeSignature: hasCodeSignature,
	}

	if provisionFile != nil {
		provBytes, err := readZipFileLimited(provisionFile, 4<<20)
		if err == nil {
			sum := sha256.Sum256(provBytes)
			out.ProvisionSHA256 = hex.EncodeToString(sum[:])
			if prov, err := ParseMobileProvision(provBytes); err == nil {
				out.ProvisionValid = true
				out.TeamName = prov.TeamName
				out.ProfileName = prov.Name
				out.ProvisionTeamIDs = append([]string(nil), prov.TeamIdentifier...)
				if appID, ok := prov.Entitlements["application-identifier"].(string); ok {
					out.ProvisionAppID = strings.TrimSpace(appID)
				}
				if !prov.ExpirationDate.IsZero() {
					exp := prov.ExpirationDate.UTC()
					out.ProvisionExpiresAt = &exp
				}
				out.ProvisionedDeviceCount = len(prov.ProvisionedDevices)
				out.ProvisionedDeviceSuffixes = maskDeviceUDIDs(prov.ProvisionedDevices, 100)
				out.SignType = classifyProvision(prov)
				if hasCodeSignature {
					out.SignDetail = "profile+codesign-detected-unverified"
				} else {
					out.SignDetail = "profile-inferred-no-codesign-marker"
				}
			}
		}
	} else if hasCodeSignature {
		out.SignDetail = "codesign-marker-without-profile"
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
	var (
		best          []byte
		processed     int
		totalReadSize int64
	)
	for _, f := range candidates {
		if processed >= maxIPAIconCandidates || totalReadSize >= maxIPATotalIconReadBytes {
			break
		}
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
		processed++
		remaining := maxIPATotalIconReadBytes - totalReadSize
		perFileMax := int64(2 << 20)
		if remaining < perFileMax {
			perFileMax = remaining
		}
		data, consumed, err := readZipFileLimitedCounted(f, perFileMax)
		totalReadSize += consumed
		if err != nil {
			continue
		}
		// Convert Apple CgBI crushed PNGs to standard web-renderable PNGs when needed.
		norm, err := NormalizePNG(data)
		if err != nil {
			continue
		}
		if len(norm) > len(best) {
			best = norm
		}
	}
	return best
}

func readZipFileLimited(f *zip.File, max int64) ([]byte, error) {
	data, _, err := readZipFileLimitedCounted(f, max)
	return data, err
}

func readZipFileLimitedCounted(f *zip.File, max int64) ([]byte, int64, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, 0, err
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, max+1))
	consumed := int64(len(data))
	if err != nil {
		return nil, consumed, err
	}
	if consumed > max {
		return nil, consumed, fmt.Errorf("zip member %s exceeds size limit (%d bytes)", f.Name, max)
	}
	return data, consumed, nil
}

// ErrIPAUncompressedLimitExceeded indicates an IPA archive's actual decompressed payload exceeds the allowed budget.
var ErrIPAUncompressedLimitExceeded = fmt.Errorf("ipa uncompressed payload exceeds allowed storage budget")

// MeasureIPAZipUncompressed streams through every member of ipaPath without writing to disk
// to measure its exact decompressed byte total and reject ZIP bombs before external signing tools unpack it.
func MeasureIPAZipUncompressed(ipaPath string, maxUncompressed int64) (totalBytes int64, fileCount int, err error) {
	zr, err := zip.OpenReader(ipaPath)
	if err != nil {
		return 0, 0, fmt.Errorf("open ipa archive: %w", err)
	}
	defer zr.Close()
	if len(zr.File) > maxIPAEntries {
		return 0, 0, fmt.Errorf("ipa archive exceeds max entry limit (%d > %d)", len(zr.File), maxIPAEntries)
	}
	for _, f := range zr.File {
		if f.Mode()&os.ModeSymlink != 0 {
			return 0, 0, fmt.Errorf("invalid ipa: archive contains disallowed symlink %q", f.Name)
		}
		if f.FileInfo().IsDir() {
			continue
		}
		fileCount++
		rc, openErr := f.Open()
		if openErr != nil {
			return 0, 0, openErr
		}
		limit := maxUncompressed - totalBytes + 1
		if maxUncompressed <= 0 {
			limit = (2 << 30) - totalBytes + 1
		}
		if limit < 1 {
			_ = rc.Close()
			return totalBytes, fileCount, ErrIPAUncompressedLimitExceeded
		}
		n, copyErr := io.Copy(io.Discard, io.LimitReader(rc, limit))
		_ = rc.Close()
		if copyErr != nil {
			return totalBytes, fileCount, copyErr
		}
		totalBytes += n
		if maxUncompressed > 0 && totalBytes > maxUncompressed {
			return totalBytes, fileCount, ErrIPAUncompressedLimitExceeded
		}
	}
	return totalBytes, fileCount, nil
}
