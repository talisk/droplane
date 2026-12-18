package artifact

import (
	"fmt"
	"net/url"
	"strings"

	"howett.net/plist"
)

type otaManifest struct {
	Items []otaItem `plist:"items"`
}

type otaItem struct {
	Assets   []otaAsset  `plist:"assets"`
	Metadata otaMetadata `plist:"metadata"`
}

type otaAsset struct {
	Kind string `plist:"kind"`
	URL  string `plist:"url"`
}

type otaMetadata struct {
	BundleIdentifier string `plist:"bundle-identifier"`
	BundleVersion    string `plist:"bundle-version"`
	Kind             string `plist:"kind"`
	Title            string `plist:"title"`
}

// GenerateManifestPlist renders a standards-compliant Apple itms-services OTA manifest.plist.
func GenerateManifestPlist(bundleID, version, title, ipaURL, iconURL string) ([]byte, error) {
	u, err := url.Parse(ipaURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, fmt.Errorf("invalid ipa download URL for manifest: %q", ipaURL)
	}
	if strings.TrimSpace(bundleID) == "" {
		return nil, fmt.Errorf("bundle identifier is required for iOS OTA manifest")
	}
	if strings.TrimSpace(version) == "" {
		version = "1.0"
	}
	if strings.TrimSpace(title) == "" {
		title = bundleID
	}

	assets := []otaAsset{
		{Kind: "software-package", URL: ipaURL},
	}
	if iconURL != "" {
		assets = append(assets,
			otaAsset{Kind: "display-image", URL: iconURL},
			otaAsset{Kind: "full-size-image", URL: iconURL},
		)
	}

	doc := otaManifest{
		Items: []otaItem{
			{
				Assets: assets,
				Metadata: otaMetadata{
					BundleIdentifier: bundleID,
					BundleVersion:    version,
					Kind:             "software",
					Title:            title,
				},
			},
		},
	}
	return plist.MarshalIndent(doc, plist.XMLFormat, "  ")
}
