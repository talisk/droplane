package artifact

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	_ "image/jpeg"
	"image/png"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/shogo82148/androidbinary"
	"github.com/shogo82148/androidbinary/apk"
)

var (
	// Resource caps for APK parsing (overridable in unit tests).
	maxAPKEntries              = 50_000
	maxAPKManifestBytes  int64 = 8 << 20  // 8 MiB
	maxAPKResourcesBytes int64 = 32 << 20 // 32 MiB
	maxAPKIconBytes      int64 = 2 << 20  // 2 MiB
	maxIconDimension           = 2048
	maxIconPixels        int64 = 4_000_000
)

var (
	// ErrUntrustedAPKSigner indicates a cryptographically verified APK whose signer is not in the allowed list.
	ErrUntrustedAPKSigner = errors.New("apk signer certificate is not in allowed publishers list")
	// ErrInvalidAPKSignature indicates cryptographic verification via apksigner failed.
	ErrInvalidAPKSignature = errors.New("apk cryptographic signature verification failed")
)

// APKInfo holds metadata extracted from an Android .apk package.
type APKInfo struct {
	AppName      string
	PackageName  string
	VersionName  string
	VersionCode  string
	MinSDK       string
	TargetSDK    string
	SignType     string // unsigned, v1 (unverified), v2/v3 (unverified), v1+v2/v3 (unverified), verified
	SignVerified bool
	SignDetail   string
	SignerSHA256 string
	IconPNG      []byte
}

// APKSignatureResult summarizes cryptographic verification output from apksigner.
type APKSignatureResult struct {
	Verified        bool
	Schemes         []string
	SignerSHA256    string
	AllSignerSHA256 []string
}

// ParseAPK safely extracts Android manifest metadata, signature markers, and app icon from an APK
// using bounded ZIP reads and image dimension guards rather than unbounded archive copies.
func ParseAPK(apkPath string) (*APKInfo, error) {
	zr, err := zip.OpenReader(apkPath)
	if err != nil {
		return nil, fmt.Errorf("open apk archive: %w", err)
	}
	defer zr.Close()

	if len(zr.File) > maxAPKEntries {
		return nil, fmt.Errorf("apk exceeds max zip entry limit (%d > %d)", len(zr.File), maxAPKEntries)
	}

	var (
		manifestFile  *zip.File
		resourcesFile *zip.File
		hasManifestMF bool
		hasSF         bool
		hasCertBlock  bool
		zipIndex      = make(map[string]*zip.File, len(zr.File))
	)
	for _, f := range zr.File {
		name := f.Name
		if _, exists := zipIndex[name]; !exists {
			zipIndex[name] = f
		}
		if name == "AndroidManifest.xml" && manifestFile == nil {
			manifestFile = f
		}
		if name == "resources.arsc" && resourcesFile == nil {
			resourcesFile = f
		}
		upper := strings.ToUpper(name)
		if strings.HasPrefix(upper, "META-INF/") && !strings.Contains(upper[len("META-INF/"):], "/") {
			switch {
			case upper == "META-INF/MANIFEST.MF":
				hasManifestMF = true
			case strings.HasSuffix(upper, ".SF"):
				hasSF = true
			case strings.HasSuffix(upper, ".RSA") || strings.HasSuffix(upper, ".DSA") || strings.HasSuffix(upper, ".EC"):
				hasCertBlock = true
			}
		}
	}

	if manifestFile == nil {
		return nil, fmt.Errorf("invalid apk: AndroidManifest.xml not found")
	}

	manifestBytes, err := readZipFileLimited(manifestFile, maxAPKManifestBytes)
	if err != nil {
		return nil, fmt.Errorf("read AndroidManifest.xml: %w", err)
	}

	var (
		table       *androidbinary.TableFile
		manifest    apk.Manifest
		pkgName     string
		versionName string
		versionCode string
		minSDK      string
		targetSDK   string
		appName     string
		iconPath    string
		parseErr    error
	)
	func() {
		defer func() {
			if rec := recover(); rec != nil {
				parseErr = fmt.Errorf("malformed android binary resource/manifest")
			}
		}()
		if err := validateAndroidBinaryBuffer(manifestBytes, 0x0003); err != nil {
			parseErr = fmt.Errorf("invalid AndroidManifest.xml structure: %w", err)
			return
		}
		if resourcesFile != nil {
			resBytes, err := readZipFileLimited(resourcesFile, maxAPKResourcesBytes)
			if err != nil {
				parseErr = fmt.Errorf("read resources.arsc: %w", err)
				return
			}
			if err := validateAndroidBinaryBuffer(resBytes, 0x0002); err != nil {
				parseErr = fmt.Errorf("invalid resources.arsc structure: %w", err)
				return
			}
			table, err = androidbinary.NewTableFile(bytes.NewReader(resBytes))
			if err != nil {
				parseErr = fmt.Errorf("parse resources.arsc: %w", err)
				return
			}
		}
		xmlFile, err := androidbinary.NewXMLFile(bytes.NewReader(manifestBytes))
		if err != nil {
			parseErr = fmt.Errorf("parse AndroidManifest.xml: %w", err)
			return
		}
		if err := xmlFile.Decode(&manifest, table, nil); err != nil {
			parseErr = fmt.Errorf("decode AndroidManifest.xml: %w", err)
			return
		}
		if v, err := manifest.Package.String(); err == nil {
			pkgName = strings.TrimSpace(v)
		}
		if v, err := manifest.VersionName.String(); err == nil {
			versionName = strings.TrimSpace(v)
		}
		if vc, err := manifest.VersionCode.Int32(); err == nil && vc > 0 {
			versionCode = strconv.FormatInt(int64(vc), 10)
		}
		if v, err := manifest.SDK.Min.Int32(); err == nil && v > 0 {
			minSDK = strconv.FormatInt(int64(v), 10)
		}
		if v, err := manifest.SDK.Target.Int32(); err == nil && v > 0 {
			targetSDK = strconv.FormatInt(int64(v), 10)
		}
		if label, err := manifest.App.Label.WithResTableConfig(nil).String(); err == nil && !androidbinary.IsResID(label) {
			appName = strings.TrimSpace(label)
		}
		if ip, err := manifest.App.Icon.WithResTableConfig(nil).String(); err == nil && ip != "" && !androidbinary.IsResID(ip) {
			iconPath = ip
		}
	}()
	if parseErr != nil {
		return nil, parseErr
	}

	hasV1 := hasManifestMF && hasSF && hasCertBlock
	hasV2, _ := hasAPKSigBlockV2(apkPath)

	out := &APKInfo{
		AppName:      appName,
		PackageName:  pkgName,
		VersionName:  versionName,
		VersionCode:  versionCode,
		MinSDK:       minSDK,
		TargetSDK:    targetSDK,
		SignType:     "unsigned",
		SignVerified: false,
		SignDetail:   "no-signature-detected",
	}
	switch {
	case hasV1 && hasV2:
		out.SignType = "v1+v2/v3 (unverified)"
		out.SignDetail = "signature-markers-detected-unverified"
	case hasV2:
		out.SignType = "v2/v3 (unverified)"
		out.SignDetail = "signature-markers-detected-unverified"
	case hasV1:
		out.SignType = "v1 (unverified)"
		out.SignDetail = "signature-markers-detected-unverified"
	}

	if iconPath != "" {
		if iconFile, ok := zipIndex[iconPath]; ok {
			if rawIcon, readErr := readZipFileLimited(iconFile, maxAPKIconBytes); readErr == nil {
				if encoded, decErr := decodeBoundedIconToPNG(rawIcon); decErr == nil {
					out.IconPNG = encoded
				}
			}
		}
	}

	return out, nil
}

const (
	maxSingleAndroidStringBytes = 64 << 10 // 64 KiB max per decoded string entry
	maxTotalAndroidDecodedBytes = 16 << 20 // 16 MiB cumulative decoded string budget
	maxTotalAndroidXMLBytes     = 16 << 20 // 16 MiB worst-case expanded XML text output budget
	maxTotalAndroidTableEntries = 250_000  // cumulative TableType / TypeSpec entry cap
	maxAndroidChunks            = 200_000
	maxAndroidNamespaces        = 4096
	androidNilStringRef         = uint32(0xFFFFFFFF)
)

// validateAndroidBinaryBuffer pre-validates ResChunk headers against expectedRootType
// (0x0003 RES_XML_TYPE for AndroidManifest.xml, 0x0002 RES_TABLE_TYPE for resources.arsc),
// exact chunk-region consumption, StringPool string/style lengths and cumulative decoded budgets,
// TablePackage string pool offsets (without double-counting aligned pools), TableType entry counts,
// uint16-overflow-safe XML attribute offsets, and worst-case expanded XML output size matching
// androidbinary v1.0.6's exact reads BEFORE passing buffers to androidbinary.
func validateAndroidBinaryBuffer(data []byte, expectedRootType uint16) error {
	if expectedRootType != 0x0002 && expectedRootType != 0x0003 {
		return fmt.Errorf("unsupported expected root chunk type 0x%04x", expectedRootType)
	}
	if len(data) < 8 {
		return fmt.Errorf("truncated binary chunk")
	}
	rootType := binary.LittleEndian.Uint16(data[0:2])
	rootHeaderSize := uint32(binary.LittleEndian.Uint16(data[2:4]))
	rootSize := binary.LittleEndian.Uint32(data[4:8])
	if rootType != expectedRootType {
		return fmt.Errorf("unexpected root chunk type 0x%04x (expected 0x%04x)", rootType, expectedRootType)
	}
	if rootHeaderSize < 8 || rootSize < rootHeaderSize || uint64(rootSize) > uint64(len(data)) {
		return fmt.Errorf("invalid root chunk size")
	}
	if rootType == 0x0002 {
		if rootHeaderSize < 12 || len(data) < 12 {
			return fmt.Errorf("truncated resource table header")
		}
		pkgCount := binary.LittleEndian.Uint32(data[8:12])
		if pkgCount > 64 {
			return fmt.Errorf("excessive resource package count %d", pkgCount)
		}
	}

	var (
		chunksVisited         int
		totalDecodedBytes     int64
		totalExpandedXMLBytes int64 = 64 // xml.Header baseline
		totalTableEntries     int64
		xmlPoolSeen           bool
		xmlPoolLens           []int64
		pendingNS             = make(map[uint32]uint32)
		nsStack               = make(map[uint32][]uint32)
		totalNSCount          int
	)

	xmlStrLen := func(ref uint32) int64 {
		if ref == androidNilStringRef || int(ref) >= len(xmlPoolLens) {
			return 0
		}
		return xmlPoolLens[ref]
	}

	xmlNSPrefixLen := func(nsRef uint32) int64 {
		if nsRef == androidNilStringRef {
			return 0
		}
		stack := nsStack[nsRef]
		if len(stack) == 0 {
			return 0
		}
		return xmlStrLen(stack[len(stack)-1]) + 1 // "prefix:"
	}

	addXMLBudget := func(n int64) error {
		if n < 0 {
			return fmt.Errorf("invalid xml expansion size")
		}
		totalExpandedXMLBytes += n
		if totalExpandedXMLBytes > maxTotalAndroidXMLBytes {
			return fmt.Errorf("expanded android xml output exceeds budget (%d bytes)", maxTotalAndroidXMLBytes)
		}
		return nil
	}

	validateStringPool := func(chunk []byte, recordLens bool) ([]int64, error) {
		if len(chunk) < 28 {
			return nil, fmt.Errorf("truncated string pool header")
		}
		cType := binary.LittleEndian.Uint16(chunk[0:2])
		hSize := uint32(binary.LittleEndian.Uint16(chunk[2:4]))
		cSize := binary.LittleEndian.Uint32(chunk[4:8])
		if cType != 0x0001 || hSize < 28 || cSize < hSize || uint64(cSize) > uint64(len(chunk)) {
			return nil, fmt.Errorf("invalid string pool chunk header")
		}
		chunk = chunk[:cSize]
		strCount := binary.LittleEndian.Uint32(chunk[8:12])
		styleCount := binary.LittleEndian.Uint32(chunk[12:16])
		flags := binary.LittleEndian.Uint32(chunk[16:20])
		strStart := binary.LittleEndian.Uint32(chunk[20:24])
		styleStart := binary.LittleEndian.Uint32(chunk[24:28])
		// androidbinary readStringPool reads Header (28 bytes) then stringStarts immediately at byte 28.
		if uint64(28)+uint64(strCount)*4+uint64(styleCount)*4 > uint64(cSize) {
			return nil, fmt.Errorf("string pool counts exceed chunk size")
		}
		if strCount > 0 && (strStart < hSize || strStart > cSize) {
			return nil, fmt.Errorf("invalid string pool stringsStart")
		}
		if styleCount > 0 && (styleStart < hSize || styleStart > cSize) {
			return nil, fmt.Errorf("invalid string pool stylesStart")
		}
		var lens []int64
		if recordLens {
			lens = make([]int64, strCount)
		}
		isUTF8 := (flags & (1 << 8)) != 0
		for i := uint32(0); i < strCount; i++ {
			idxOff := 28 + i*4
			relStart := binary.LittleEndian.Uint32(chunk[idxOff : idxOff+4])
			pos := uint64(strStart) + uint64(relStart)
			if pos >= uint64(cSize) {
				return nil, fmt.Errorf("string pool entry offset out of bounds")
			}
			var decodedBytes int64
			var utf8WorstBytes int64
			if isUTF8 {
				// androidbinary readUTF8: skip utf16 length (1-2 bytes), read utf8 byte length (1-2 bytes), then make([]uint8, size).
				p := pos
				if p >= uint64(cSize) {
					return nil, fmt.Errorf("truncated utf8 string char length")
				}
				if (chunk[p] & 0x80) != 0 {
					p += 2
				} else {
					p++
				}
				if p >= uint64(cSize) {
					return nil, fmt.Errorf("truncated utf8 string byte length")
				}
				var bLen uint64
				if (chunk[p] & 0x80) != 0 {
					if p+1 >= uint64(cSize) {
						return nil, fmt.Errorf("truncated utf8 2-byte length")
					}
					bLen = (uint64(chunk[p]&0x7F) << 8) | uint64(chunk[p+1])
					p += 2
				} else {
					bLen = uint64(chunk[p])
					p++
				}
				if bLen > maxSingleAndroidStringBytes || p+bLen > uint64(cSize) {
					return nil, fmt.Errorf("utf8 string length exceeds bounds")
				}
				decodedBytes = int64(bLen)
				utf8WorstBytes = int64(bLen)
			} else {
				// androidbinary readUTF16: read 1 or 2 uint16 length words, then make([]uint16, size).
				p := pos
				if p+2 > uint64(cSize) {
					return nil, fmt.Errorf("truncated utf16 string length")
				}
				first := binary.LittleEndian.Uint16(chunk[p : p+2])
				p += 2
				var u16Len uint64
				if (first & 0x8000) != 0 {
					if p+2 > uint64(cSize) {
						return nil, fmt.Errorf("truncated utf16 extended length")
					}
					second := binary.LittleEndian.Uint16(chunk[p : p+2])
					p += 2
					u16Len = (uint64(first&0x7FFF) << 16) | uint64(second)
				} else {
					u16Len = uint64(first)
				}
				byteLen := u16Len * 2
				if byteLen > maxSingleAndroidStringBytes || p+byteLen > uint64(cSize) {
					return nil, fmt.Errorf("utf16 string length exceeds bounds")
				}
				decodedBytes = int64(byteLen)
				// Every UTF-16 code unit encodes to at most 3 UTF-8 bytes.
				utf8WorstBytes = int64(u16Len) * 3
			}
			totalDecodedBytes += decodedBytes
			if totalDecodedBytes > maxTotalAndroidDecodedBytes {
				return nil, fmt.Errorf("cumulative android string pool decoded size exceeds budget")
			}
			if recordLens {
				lens[i] = utf8WorstBytes
			}
		}
		for i := uint32(0); i < styleCount; i++ {
			idxOff := 28 + strCount*4 + i*4
			relStart := binary.LittleEndian.Uint32(chunk[idxOff : idxOff+4])
			if uint64(styleStart)+uint64(relStart)+12 > uint64(cSize) {
				return nil, fmt.Errorf("string pool style offset out of bounds")
			}
		}
		return lens, nil
	}

	var walk func(buf []byte, depth int, parentHeaderSize uint32, visitedPools map[uint32]bool) error
	walk = func(buf []byte, depth int, parentHeaderSize uint32, visitedPools map[uint32]bool) error {
		if depth > 8 {
			return fmt.Errorf("chunk nesting too deep")
		}
		off := uint32(0)
		for uint64(off)+8 <= uint64(len(buf)) {
			chunksVisited++
			if chunksVisited > maxAndroidChunks {
				return fmt.Errorf("too many binary chunks")
			}
			cType := binary.LittleEndian.Uint16(buf[off : off+2])
			hSize := uint32(binary.LittleEndian.Uint16(buf[off+2 : off+4]))
			cSize := binary.LittleEndian.Uint32(buf[off+4 : off+8])
			if hSize < 8 || cSize < hSize || uint64(off)+uint64(cSize) > uint64(len(buf)) {
				return fmt.Errorf("invalid nested chunk bounds")
			}
			chunk := buf[off : off+cSize]
			switch cType {
			case 0x0001: // RES_STRING_POOL_TYPE
				recordXML := rootType == 0x0003 && depth == 0
				if recordXML && xmlPoolSeen {
					return fmt.Errorf("duplicate xml root string pool")
				}
				lens, err := validateStringPool(chunk, recordXML)
				if err != nil {
					return err
				}
				if recordXML {
					xmlPoolSeen = true
					xmlPoolLens = lens
				}
				if visitedPools != nil {
					visitedPools[parentHeaderSize+off] = true
				}
			case 0x0200: // RES_TABLE_PACKAGE_TYPE
				// ResTablePackage: header(8) + id(4) + name(256) + typeStrings(4) + lastPublicType(4) + keyStrings(4) + lastPublicKey(4) = 284 bytes.
				if len(chunk) < 284 || hSize < 284 {
					return fmt.Errorf("truncated table package header")
				}
				typeStringsOff := binary.LittleEndian.Uint32(chunk[268:272])
				keyStringsOff := binary.LittleEndian.Uint32(chunk[276:280])
				if typeStringsOff < hSize || uint64(typeStringsOff)+28 > uint64(cSize) {
					return fmt.Errorf("table package typeStrings offset out of bounds")
				}
				if keyStringsOff < hSize || uint64(keyStringsOff)+28 > uint64(cSize) {
					return fmt.Errorf("table package keyStrings offset out of bounds")
				}
				pkgVisitedPools := make(map[uint32]bool)
				if err := walk(chunk[hSize:], depth+1, hSize, pkgVisitedPools); err != nil {
					return err
				}
				// Validate typeStrings/keyStrings only if they were NOT already validated at aligned offsets during walk
				// so aligned pools are never double-counted while unaligned/overlapping offsets are still strictly checked.
				if !pkgVisitedPools[typeStringsOff] {
					if _, err := validateStringPool(chunk[typeStringsOff:], false); err != nil {
						return fmt.Errorf("table package typeStrings: %w", err)
					}
					pkgVisitedPools[typeStringsOff] = true
				}
				if !pkgVisitedPools[keyStringsOff] {
					if _, err := validateStringPool(chunk[keyStringsOff:], false); err != nil {
						return fmt.Errorf("table package keyStrings: %w", err)
					}
					pkgVisitedPools[keyStringsOff] = true
				}
			case 0x0201: // RES_TABLE_TYPE_TYPE
				if len(chunk) < 20 || hSize < 20 {
					return fmt.Errorf("truncated table type header")
				}
				entryCount := binary.LittleEndian.Uint32(chunk[12:16])
				entriesStart := binary.LittleEndian.Uint32(chunk[16:20])
				if uint64(hSize)+uint64(entryCount)*4 > uint64(cSize) || entriesStart > cSize {
					return fmt.Errorf("table type entryCount exceeds chunk size")
				}
				totalTableEntries += int64(entryCount)
				if totalTableEntries > maxTotalAndroidTableEntries {
					return fmt.Errorf("cumulative resource table entries exceed limit")
				}
			case 0x0202: // RES_TABLE_TYPE_SPEC_TYPE
				if len(chunk) < 16 || hSize < 16 {
					return fmt.Errorf("truncated type spec header")
				}
				entryCount := binary.LittleEndian.Uint32(chunk[12:16])
				if uint64(hSize)+uint64(entryCount)*4 > uint64(cSize) {
					return fmt.Errorf("type spec entryCount exceeds chunk size")
				}
				totalTableEntries += int64(entryCount)
				if totalTableEntries > maxTotalAndroidTableEntries {
					return fmt.Errorf("cumulative resource table entries exceed limit")
				}
			case 0x0100: // RES_XML_START_NAMESPACE_TYPE
				if rootType != 0x0003 || !xmlPoolSeen {
					return fmt.Errorf("xml namespace chunk outside initialized xml document")
				}
				if hSize < 16 || uint64(hSize)+8 > uint64(cSize) {
					return fmt.Errorf("truncated xml start namespace ext")
				}
				prefixRef := binary.LittleEndian.Uint32(chunk[hSize : hSize+4])
				uriRef := binary.LittleEndian.Uint32(chunk[hSize+4 : hSize+8])
				totalNSCount++
				if totalNSCount > maxAndroidNamespaces || len(pendingNS) >= 1024 {
					return fmt.Errorf("excessive xml namespace declarations")
				}
				pendingNS[uriRef] = prefixRef
				nsStack[uriRef] = append(nsStack[uriRef], prefixRef)
			case 0x0101: // RES_XML_END_NAMESPACE_TYPE
				if rootType != 0x0003 || !xmlPoolSeen {
					return fmt.Errorf("xml namespace chunk outside initialized xml document")
				}
				if hSize < 16 || uint64(hSize)+8 > uint64(cSize) {
					return fmt.Errorf("truncated xml end namespace ext")
				}
				uriRef := binary.LittleEndian.Uint32(chunk[hSize+4 : hSize+8])
				if stack := nsStack[uriRef]; len(stack) > 0 {
					nsStack[uriRef] = stack[:len(stack)-1]
				}
			case 0x0102: // RES_XML_START_ELEMENT_TYPE
				// androidbinary v1.0.6 xml.go:284 computes offset := int64(ext.AttributeStart + header.Header.HeaderSize)
				// using uint16 arithmetic before widening to int64. Reject any hSize + attrStart > 0xFFFF so
				// uint16 wraparound cannot redirect attribute reads to an unvalidated earlier chunk offset.
				if rootType != 0x0003 || !xmlPoolSeen {
					return fmt.Errorf("xml start element outside initialized xml document")
				}
				if hSize < 16 || hSize > 0xFFFF || uint64(hSize)+20 > uint64(cSize) {
					return fmt.Errorf("truncated xml start element ext")
				}
				elemNS := binary.LittleEndian.Uint32(chunk[hSize : hSize+4])
				elemName := binary.LittleEndian.Uint32(chunk[hSize+4 : hSize+8])
				attrStart := uint32(binary.LittleEndian.Uint16(chunk[hSize+8 : hSize+10]))
				attrSize := uint32(binary.LittleEndian.Uint16(chunk[hSize+10 : hSize+12]))
				attrCount := uint32(binary.LittleEndian.Uint16(chunk[hSize+12 : hSize+14]))
				if hSize+attrStart > 0xFFFF {
					return fmt.Errorf("xml attribute offset overflows uint16")
				}
				if attrCount > 0 && (attrStart < 20 || attrSize < 20) {
					return fmt.Errorf("invalid xml attribute offset or size")
				}
				if uint64(hSize)+uint64(attrStart)+uint64(attrSize)*uint64(attrCount) > uint64(cSize) {
					return fmt.Errorf("xml attribute table exceeds chunk size")
				}
				if err := addXMLBudget(2 + xmlNSPrefixLen(elemNS) + xmlStrLen(elemName)); err != nil {
					return err
				}
				if len(pendingNS) > 0 {
					for uriRef, prefixRef := range pendingNS {
						// ` xmlns:prefix="escaped_uri"` (xml.Escape worst-case 6x expansion)
						if err := addXMLBudget(10 + xmlStrLen(prefixRef) + 6*xmlStrLen(uriRef)); err != nil {
							return err
						}
					}
					clear(pendingNS)
				}
				for i := uint32(0); i < attrCount; i++ {
					aOff := hSize + attrStart + i*attrSize
					attrNS := binary.LittleEndian.Uint32(chunk[aOff : aOff+4])
					attrName := binary.LittleEndian.Uint32(chunk[aOff+4 : aOff+8])
					rawVal := binary.LittleEndian.Uint32(chunk[aOff+8 : aOff+12])
					valCost := int64(16) // formatted typed value e.g. "@0x00000000" or decimal int
					if rawVal != androidNilStringRef {
						valCost = 6 * xmlStrLen(rawVal)
					}
					// ` name="escaped_value"`
					if err := addXMLBudget(4 + xmlNSPrefixLen(attrNS) + xmlStrLen(attrName) + valCost); err != nil {
						return err
					}
				}
			case 0x0103: // RES_XML_END_ELEMENT_TYPE
				if rootType != 0x0003 || !xmlPoolSeen {
					return fmt.Errorf("xml end element outside initialized xml document")
				}
				if hSize < 16 || uint64(hSize)+8 > uint64(cSize) {
					return fmt.Errorf("truncated xml end element ext")
				}
				elemNS := binary.LittleEndian.Uint32(chunk[hSize : hSize+4])
				elemName := binary.LittleEndian.Uint32(chunk[hSize+4 : hSize+8])
				if err := addXMLBudget(3 + xmlNSPrefixLen(elemNS) + xmlStrLen(elemName)); err != nil {
					return err
				}
			case 0x0104: // RES_XML_CDATA_TYPE
				if rootType != 0x0003 || !xmlPoolSeen {
					return fmt.Errorf("xml cdata outside initialized xml document")
				}
				if hSize < 16 || uint64(hSize)+8 > uint64(cSize) {
					return fmt.Errorf("truncated xml cdata ext")
				}
				dataRef := binary.LittleEndian.Uint32(chunk[hSize : hSize+4])
				if err := addXMLBudget(6 * xmlStrLen(dataRef)); err != nil {
					return err
				}
			}
			off += cSize
		}
		if uint64(off) != uint64(len(buf)) {
			return fmt.Errorf("trailing unvalidated bytes in binary chunk (%d bytes remaining)", len(buf)-int(off))
		}
		return nil
	}
	return walk(data[rootHeaderSize:rootSize], 0, rootHeaderSize, nil)
}

func decodeBoundedIconToPNG(raw []byte) ([]byte, error) {
	cfg, _, err := image.DecodeConfig(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	if cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width > maxIconDimension || cfg.Height > maxIconDimension || int64(cfg.Width)*int64(cfg.Height) > maxIconPixels {
		return nil, fmt.Errorf("icon dimensions %dx%d exceed limit", cfg.Width, cfg.Height)
	}
	img, _, err := image.Decode(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

var (
	apkSignerSHA256LineRE        = regexp.MustCompile(`^Signer #([1-9][0-9]*) certificate SHA-256 digest:\s*([0-9a-fA-F:]+)$`)
	apkSignerSDKRangeCertRE      = regexp.MustCompile(`^Signer \(minSdkVersion=[^)]+\) certificate SHA-256 digest:\s*([0-9a-fA-F:]+)$`)
	apkSignerPublicKeySHA256RE   = regexp.MustCompile(`^(?:Signer #[1-9][0-9]*|Signer \(minSdkVersion=[^)]+\)|Signer #[1-9][0-9]* in lineage|Source Stamp Signer)\s+public key SHA-256 digest:\s*([0-9a-fA-F:]+)$`)
	apkSignerLineageCertSHA256RE = regexp.MustCompile(`^Signer #[1-9][0-9]* in lineage certificate SHA-256 digest:\s*([0-9a-fA-F:]+)$`)
	apkSignerNumberLineRE        = regexp.MustCompile(`^Number of signers:\s*([0-9]+)$`)
	apkSignerSHA256GenericRE     = regexp.MustCompile(`(?i)^signer(?:\s*#|\s*\().*sha-?256`)
)

// NormalizeStrictSHA256Digest validates and normalizes a 64-character SHA-256 hex digest
// (optionally colon-separated like AA:BB:... as printed by keytool/openssl).
// Rejects any non-hex characters or lengths != 64 hex chars.
func NormalizeStrictSHA256Digest(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("empty sha-256 digest")
	}
	var b strings.Builder
	b.Grow(64)
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9':
			b.WriteRune(r)
		case r >= 'a' && r <= 'f':
			b.WriteRune(r)
		case r >= 'A' && r <= 'F':
			b.WriteRune(r + ('a' - 'A'))
		case r == ':':
			continue
		default:
			return "", fmt.Errorf("invalid character in sha-256 digest")
		}
	}
	if b.Len() != 64 {
		return "", fmt.Errorf("sha-256 digest must be 64 hex characters (got %d)", b.Len())
	}
	return b.String(), nil
}

// VerifyAPKWithApksigner runs Android's apksigner tool to cryptographically verify an APK's
// signature and strictly check ALL APK signer certificate SHA-256 digests against allowedSignerSHA256.
// Source Stamp or lineage certificates are NOT treated as APK signers.
func VerifyAPKWithApksigner(ctx context.Context, apkPath, apksignerBin string, allowedSignerSHA256 []string) (*APKSignatureResult, error) {
	bin := strings.TrimSpace(apksignerBin)
	if bin == "" {
		bin = "apksigner"
	}
	resolved, err := exec.LookPath(bin)
	if err != nil {
		return nil, fmt.Errorf("apksigner binary %q not found: %w", bin, err)
	}

	runCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	cmd := exec.CommandContext(runCtx, resolved, "verify", "--verbose", "--print-certs", apkPath)
	pathEnv := os.Getenv("PATH")
	if pathEnv == "" {
		pathEnv = "/usr/local/bin:/usr/bin:/bin"
	}
	cmdEnv := []string{"PATH=" + pathEnv, "LANG=C"}
	if javaHome := strings.TrimSpace(os.Getenv("JAVA_HOME")); javaHome != "" {
		cmdEnv = append(cmdEnv, "JAVA_HOME="+javaHome)
	}
	cmd.Env = cmdEnv
	var stdout, stderr bytes.Buffer
	outCap := &cappedWriter{w: &stdout, remaining: 64 << 10}
	errCap := &cappedWriter{w: &stderr, remaining: 64 << 10}
	cmd.Stdout = outCap
	cmd.Stderr = errCap
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%w: apksigner verify failed", ErrInvalidAPKSignature)
	}
	if outCap.truncated {
		return nil, fmt.Errorf("%w: apksigner output truncated", ErrInvalidAPKSignature)
	}

	res := &APKSignatureResult{Verified: true}
	signerByIdx := make(map[int]string)
	var sdkRangeDigests []string
	maxSignerIdx := 0
	expectedSignerCount := -1

	for _, line := range strings.Split(stdout.String(), "\n") {
		l := strings.TrimSpace(line)
		lower := strings.ToLower(l)
		switch {
		case strings.HasPrefix(lower, "verified using v1 scheme") && strings.HasSuffix(lower, "true"):
			res.Schemes = append(res.Schemes, "v1")
		case strings.HasPrefix(lower, "verified using v2 scheme") && strings.HasSuffix(lower, "true"):
			res.Schemes = append(res.Schemes, "v2")
		case strings.HasPrefix(lower, "verified using v3 scheme") && strings.HasSuffix(lower, "true"):
			res.Schemes = append(res.Schemes, "v3")
		case strings.HasPrefix(lower, "verified using v3.1 scheme") && strings.HasSuffix(lower, "true"):
			res.Schemes = append(res.Schemes, "v3.1")
		default:
			if m := apkSignerNumberLineRE.FindStringSubmatch(l); len(m) == 2 {
				if expectedSignerCount != -1 {
					return nil, fmt.Errorf("%w: duplicate Number of signers declaration", ErrInvalidAPKSignature)
				}
				n, convErr := strconv.Atoi(m[1])
				if convErr != nil || n <= 0 {
					return nil, fmt.Errorf("%w: invalid apksigner signer count", ErrInvalidAPKSignature)
				}
				expectedSignerCount = n
				continue
			}
			// Strictly match ONLY active APK signer certificate SHA-256 lines; recognize known
			// public-key / historical lineage roles explicitly while FAILING CLOSED on any
			// unexpected or malformed Signer SHA-256 output line.
			if m := apkSignerSHA256LineRE.FindStringSubmatch(l); len(m) == 3 {
				idx, convErr := strconv.Atoi(m[1])
				if convErr != nil || idx <= 0 {
					return nil, fmt.Errorf("%w: invalid apk signer index", ErrInvalidAPKSignature)
				}
				norm, normErr := NormalizeStrictSHA256Digest(m[2])
				if normErr != nil {
					return nil, fmt.Errorf("%w: malformed apk signer digest", ErrInvalidAPKSignature)
				}
				if prev, dup := signerByIdx[idx]; dup && prev != norm {
					return nil, fmt.Errorf("%w: conflicting duplicate digest for signer #%d", ErrInvalidAPKSignature, idx)
				}
				signerByIdx[idx] = norm
				if idx > maxSignerIdx {
					maxSignerIdx = idx
				}
			} else if m := apkSignerSDKRangeCertRE.FindStringSubmatch(l); len(m) == 2 {
				norm, normErr := NormalizeStrictSHA256Digest(m[1])
				if normErr != nil {
					return nil, fmt.Errorf("%w: malformed sdk-range apk signer digest", ErrInvalidAPKSignature)
				}
				sdkRangeDigests = append(sdkRangeDigests, norm)
			} else if m := apkSignerPublicKeySHA256RE.FindStringSubmatch(l); len(m) == 2 {
				// Standard apksigner --print-certs output emits both certificate and public key SHA-256 digests.
				if _, normErr := NormalizeStrictSHA256Digest(m[1]); normErr != nil {
					return nil, fmt.Errorf("%w: malformed apk signer public key digest", ErrInvalidAPKSignature)
				}
			} else if m := apkSignerLineageCertSHA256RE.FindStringSubmatch(l); len(m) == 2 {
				// Historical lineage certificate digest (not an active signer; validate format only).
				if _, normErr := NormalizeStrictSHA256Digest(m[1]); normErr != nil {
					return nil, fmt.Errorf("%w: malformed apk lineage digest", ErrInvalidAPKSignature)
				}
			} else if apkSignerSHA256GenericRE.MatchString(l) {
				return nil, fmt.Errorf("%w: unparseable apk signer sha-256 output line", ErrInvalidAPKSignature)
			}
		}
	}
	if expectedSignerCount <= 0 {
		return nil, fmt.Errorf("%w: missing Number of signers in apksigner output", ErrInvalidAPKSignature)
	}
	if len(signerByIdx) == 0 {
		return nil, fmt.Errorf("%w: no apk signer certificate digest reported", ErrInvalidAPKSignature)
	}
	if len(signerByIdx) != expectedSignerCount || maxSignerIdx != expectedSignerCount {
		return nil, fmt.Errorf("%w: parsed signer count (%d) does not match reported Number of signers (%d)", ErrInvalidAPKSignature, len(signerByIdx), expectedSignerCount)
	}
	// Require contiguous signer indices 1..expectedSignerCount so no signer line was dropped or skipped.
	digests := make([]string, 0, expectedSignerCount+len(sdkRangeDigests))
	for i := 1; i <= expectedSignerCount; i++ {
		d, ok := signerByIdx[i]
		if !ok {
			return nil, fmt.Errorf("%w: missing signer #%d digest in apksigner output", ErrInvalidAPKSignature, i)
		}
		digests = append(digests, d)
	}
	digests = append(digests, sdkRangeDigests...)
	res.SignerSHA256 = digests[0]
	res.AllSignerSHA256 = digests

	if len(allowedSignerSHA256) > 0 {
		allowedSet := make(map[string]struct{}, len(allowedSignerSHA256))
		for _, d := range allowedSignerSHA256 {
			norm, normErr := NormalizeStrictSHA256Digest(d)
			if normErr != nil {
				return nil, fmt.Errorf("%w: invalid configured allowed signer digest", ErrUntrustedAPKSigner)
			}
			allowedSet[norm] = struct{}{}
		}
		// Require ALL APK signers on the verified package to be authorized publishers.
		for _, d := range digests {
			if _, ok := allowedSet[d]; !ok {
				return nil, ErrUntrustedAPKSigner
			}
		}
	}

	return res, nil
}

type cappedWriter struct {
	w         io.Writer
	remaining int
	truncated bool
}

func (c *cappedWriter) Write(p []byte) (int, error) {
	if c.remaining <= 0 {
		if len(p) > 0 {
			c.truncated = true
		}
		return len(p), nil
	}
	n := len(p)
	if n > c.remaining {
		n = c.remaining
		c.truncated = true
	}
	_, _ = c.w.Write(p[:n])
	c.remaining -= n
	return len(p), nil
}

// hasAPKSigBlockV2 validates the structural presence of an APK Signing Block
// immediately preceding the ZIP Central Directory (per APK Signature Scheme v2/v3 spec).
func hasAPKSigBlockV2(apkPath string) (bool, error) {
	f, err := os.Open(apkPath)
	if err != nil {
		return false, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return false, err
	}
	size := fi.Size()
	if size < 22 {
		return false, nil
	}

	// Locate ZIP End of Central Directory (EOCD) within the last 65557 bytes.
	tailLen := int64(22 + 65535)
	if size < tailLen {
		tailLen = size
	}
	tail := make([]byte, tailLen)
	if _, err := f.ReadAt(tail, size-tailLen); err != nil && err != io.EOF {
		return false, err
	}

	eocdIdx := -1
	for i := len(tail) - 22; i >= 0; i-- {
		if binary.LittleEndian.Uint32(tail[i:i+4]) == 0x06054b50 {
			commentLen := int(binary.LittleEndian.Uint16(tail[i+20 : i+22]))
			if i+22+commentLen == len(tail) {
				eocdIdx = i
				break
			}
		}
	}
	if eocdIdx < 0 {
		return false, nil
	}

	cdOffset := int64(binary.LittleEndian.Uint32(tail[eocdIdx+16 : eocdIdx+20]))
	if cdOffset < 32 || cdOffset > size-22 {
		return false, nil
	}

	var footer [24]byte
	if _, err := f.ReadAt(footer[:], cdOffset-24); err != nil {
		return false, err
	}
	if string(footer[8:24]) != "APK Sig Block 42" {
		return false, nil
	}
	blockSizeFooter := binary.LittleEndian.Uint64(footer[0:8])
	if blockSizeFooter < 24 || blockSizeFooter > uint64(cdOffset-8) {
		return false, nil
	}
	blockStart := cdOffset - int64(blockSizeFooter) - 8
	if blockStart < 0 {
		return false, nil
	}
	var headerSizeBuf [8]byte
	if _, err := f.ReadAt(headerSizeBuf[:], blockStart); err != nil {
		return false, err
	}
	blockSizeHeader := binary.LittleEndian.Uint64(headerSizeBuf[:])
	return blockSizeHeader == blockSizeFooter, nil
}
