package signer

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"debug/macho"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"io"
	"math"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/talisk/droplane/internal/artifact"
	"howett.net/plist"
)

// ErrResignVerifyFailed indicates a post-resign IPA failed cryptographic code signature,
// entitlement, certificate, or provisioning-profile identity verification.
var ErrResignVerifyFailed = errors.New("resigned ipa cryptographic code signature verification failed")

const (
	lcCodeSignature          = 0x0000001d
	csMagicEmbeddedSignature = 0xfade0cc0
	csMagicCodeDirectory     = 0xfade0c02
	csMagicEntitlements      = 0xfade7171
	csMagicBlobWrapper       = 0xfade0b01

	csSlotCodeDirectory         = 0x00000000
	csSlotEntitlements          = 0x00000005
	csSlotAlternateCodeDirStart = 0x00001000
	csSlotAlternateCodeDirEnd   = 0x00001005
	csSlotSignature             = 0x00010000

	csHashTypeSHA1        = 1
	csHashTypeSHA256      = 2
	csHashTypeSHA256Trunc = 3
	csHashTypeSHA384      = 4

	maxVerifyIPAEntries       = 50_000
	maxVerifyMetadataBytes    = 8 << 20   // 8 MiB for Info.plist / CodeResources / profile
	maxVerifyExecutableBytes  = 256 << 20 // 256 MiB max Mach-O executable size
	maxVerifySuperBlobBytes   = 16 << 20  // 16 MiB max LC_CODE_SIGNATURE SuperBlob
	maxVerifySuperBlobEntries = 64
)

type verifyIPAInfoPlist struct {
	CFBundleIdentifier string `plist:"CFBundleIdentifier"`
	CFBundleExecutable string `plist:"CFBundleExecutable"`
}

// VerifyResignedIPASignature independently and cryptographically verifies that ipaPath:
//  1. Contains a single clean Payload/<App>.app bundle with no symlinks or duplicate metadata/executable entries.
//  2. Embeds the exact server provisioning profile (SHA-256 match) whose entitlements authorize expectedBundleID
//     and allowedTeamIDs, and whose DeveloperCertificates (when present) include the server signing certificate.
//  3. Contains a valid non-empty _CodeSignature/CodeResources plist and Mach-O executable (<CFBundleExecutable>).
//  4. For every architecture slice of the Mach-O executable, carries a valid LC_CODE_SIGNATURE SuperBlob whose:
//     - Primary (and any alternate) CodeDirectory binds ident == expectedBundleID, teamID in profile TeamIdentifier
//     (and AllowedTeamIDs), special slots -1 (Info.plist), -3 (CodeResources), -5 (Entitlements), and all code pages.
//     - Signed CSSLOT_ENTITLEMENTS binds application-identifier == <profile AppIDPrefix>.<expectedBundleID>
//     (per Apple QA1879) and consistent com.apple.developer.team-identifier.
//     - Detached DER CMS signature in CSSLOT_SIGNATURESLOT cryptographically verifies over the raw primary
//     CodeDirectory bytes and was signed exclusively by the configured server signing certificate.
func VerifyResignedIPASignature(ctx context.Context, cfg ZSignConfig, ipaPath, expectedBundleID string) error {
	expectedBundleID = strings.TrimSpace(expectedBundleID)
	if expectedBundleID == "" {
		return fmt.Errorf("%w: empty expected bundle id", ErrResignVerifyFailed)
	}
	if !cfg.Enabled() {
		return fmt.Errorf("%w: zsign signing identity not configured", ErrResignVerifyFailed)
	}

	// 1. Validate server provisioning profile and compute its expected digest + authorized App ID Prefix / Teams.
	if err := ValidateBundleIDAgainstProfile(cfg.ProvisionPath, expectedBundleID, cfg.AllowedTeamIDs...); err != nil {
		return fmt.Errorf("%w: %v", ErrResignVerifyFailed, err)
	}
	serverProvRaw, err := os.ReadFile(cfg.ProvisionPath)
	if err != nil {
		return fmt.Errorf("%w: read server provisioning profile: %v", ErrResignVerifyFailed, err)
	}
	serverProvSum := sha256.Sum256(serverProvRaw)
	serverProvSHA256 := hex.EncodeToString(serverProvSum[:])
	serverProv, err := artifact.ParseMobileProvision(serverProvRaw)
	if err != nil {
		return fmt.Errorf("%w: parse server provisioning profile: %v", ErrResignVerifyFailed, err)
	}
	provAppID, _ := serverProv.Entitlements["application-identifier"].(string)
	provAppID = strings.TrimSpace(provAppID)
	dot := strings.IndexByte(provAppID, '.')
	if dot <= 0 || dot+1 >= len(provAppID) {
		return fmt.Errorf("%w: invalid server provisioning profile application-identifier", ErrResignVerifyFailed)
	}
	expectedAppIDPrefix := provAppID[:dot]
	expectedSignedAppID := expectedAppIDPrefix + "." + expectedBundleID

	allowedTeamSet := make(map[string]struct{}, len(serverProv.TeamIdentifier))
	for _, t := range serverProv.TeamIdentifier {
		if s := strings.TrimSpace(t); s != "" {
			allowedTeamSet[s] = struct{}{}
		}
	}
	if len(allowedTeamSet) == 0 {
		return fmt.Errorf("%w: server provisioning profile missing TeamIdentifier", ErrResignVerifyFailed)
	}
	var configTeamSet map[string]struct{}
	if len(cfg.AllowedTeamIDs) > 0 {
		configTeamSet = make(map[string]struct{}, len(cfg.AllowedTeamIDs))
		for _, t := range cfg.AllowedTeamIDs {
			if s := strings.TrimSpace(t); s != "" {
				configTeamSet[s] = struct{}{}
			}
		}
	}

	// Allocate or reuse caller-managed 0700 work directory for leaf-cert extraction and CMS verification.
	verifyDir := cfg.WorkDir
	ownVerifyDir := false
	if verifyDir == "" {
		verifyDir, err = os.MkdirTemp(cfg.TempBaseDir, "droplane-csverify-*")
		if err != nil {
			return fmt.Errorf("%w: create verify temp dir: %v", ErrResignVerifyFailed, err)
		}
		ownVerifyDir = true
	}
	_ = os.Chmod(verifyDir, 0o700)
	defer func() {
		if ownVerifyDir {
			_ = wipeAndRemoveDir(verifyDir)
		} else {
			_ = wipeDirContents(verifyDir)
		}
	}()

	// 2. Enforce verify workspace budget BEFORE extracting any .p12 leaf certificate to disk,
	// then load expected server leaf certificate into verifyDir (never writing private keys to disk).
	const minVerifyScratchBytes = int64(32 << 10)
	if cfg.MaxVerifyWorkBytes > 0 && cfg.MaxVerifyWorkBytes < minVerifyScratchBytes {
		return fmt.Errorf("%w: verify workspace budget too small (%d < %d)", ErrResignVerifyFailed, cfg.MaxVerifyWorkBytes, minVerifyScratchBytes)
	}
	serverLeaf, serverLeafPEM, err := loadServerLeafCert(ctx, cfg, verifyDir)
	if err != nil {
		return fmt.Errorf("%w: load server signing certificate: %v", ErrResignVerifyFailed, err)
	}
	if len(serverProv.DeveloperCertificates) > 0 {
		matchedCert := false
		for _, rawCert := range serverProv.DeveloperCertificates {
			if bytes.Equal(rawCert, serverLeaf.Raw) {
				matchedCert = true
				break
			}
		}
		if !matchedCert {
			return fmt.Errorf("%w: server signing certificate is not authorized by server provisioning profile DeveloperCertificates", ErrResignVerifyFailed)
		}
	}

	// 3. Inspect IPA archive strictly (single .app, no symlinks, no duplicate critical files).
	zr, err := zip.OpenReader(ipaPath)
	if err != nil {
		return fmt.Errorf("%w: open resigned ipa: %v", ErrResignVerifyFailed, err)
	}
	defer zr.Close()
	if len(zr.File) > maxVerifyIPAEntries {
		return fmt.Errorf("%w: resigned ipa exceeds entry limit", ErrResignVerifyFailed)
	}

	var (
		appDir        string
		infoFile      *zip.File
		provFile      *zip.File
		codeResFile   *zip.File
		appTopEntries = make(map[string][]*zip.File)
	)
	for _, f := range zr.File {
		if f.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: resigned ipa contains symlink %q", ErrResignVerifyFailed, f.Name)
		}
		raw := strings.ReplaceAll(f.Name, "\\", "/")
		if strings.HasPrefix(raw, "/") || strings.Contains("/"+path.Clean(raw)+"/", "/../") {
			return fmt.Errorf("%w: resigned ipa contains unsafe path %q", ErrResignVerifyFailed, f.Name)
		}
		clean := strings.TrimPrefix(path.Clean(raw), "./")
		parts := strings.Split(clean, "/")
		if len(parts) >= 2 && parts[0] == "Payload" && strings.HasSuffix(parts[1], ".app") {
			curAppDir := parts[0] + "/" + parts[1] + "/"
			if appDir != "" && appDir != curAppDir {
				return fmt.Errorf("%w: resigned ipa contains multiple .app bundles", ErrResignVerifyFailed)
			}
			appDir = curAppDir
			if len(parts) == 3 {
				appTopEntries[parts[2]] = append(appTopEntries[parts[2]], f)
				switch parts[2] {
				case "Info.plist":
					if infoFile != nil {
						return fmt.Errorf("%w: duplicate Info.plist in resigned ipa", ErrResignVerifyFailed)
					}
					infoFile = f
				case "embedded.mobileprovision":
					if provFile != nil {
						return fmt.Errorf("%w: duplicate embedded.mobileprovision in resigned ipa", ErrResignVerifyFailed)
					}
					provFile = f
				}
			} else if len(parts) == 4 && parts[2] == "_CodeSignature" && parts[3] == "CodeResources" {
				if codeResFile != nil {
					return fmt.Errorf("%w: duplicate _CodeSignature/CodeResources in resigned ipa", ErrResignVerifyFailed)
				}
				codeResFile = f
			}
		}
	}
	if infoFile == nil || provFile == nil || codeResFile == nil {
		return fmt.Errorf("%w: resigned ipa missing Info.plist, embedded.mobileprovision, or _CodeSignature/CodeResources", ErrResignVerifyFailed)
	}

	infoBytes, err := readZipEntryBounded(infoFile, maxVerifyMetadataBytes)
	if err != nil {
		return fmt.Errorf("%w: read Info.plist: %v", ErrResignVerifyFailed, err)
	}
	var parsedInfo verifyIPAInfoPlist
	if _, err := plist.Unmarshal(infoBytes, &parsedInfo); err != nil {
		return fmt.Errorf("%w: parse Info.plist: %v", ErrResignVerifyFailed, err)
	}
	if strings.TrimSpace(parsedInfo.CFBundleIdentifier) != expectedBundleID {
		return fmt.Errorf("%w: Info.plist CFBundleIdentifier mismatch", ErrResignVerifyFailed)
	}
	execName := strings.TrimSpace(parsedInfo.CFBundleExecutable)
	if execName == "" || strings.ContainsAny(execName, `/\`) || execName == "." || execName == ".." {
		return fmt.Errorf("%w: invalid or missing CFBundleExecutable in Info.plist", ErrResignVerifyFailed)
	}

	embeddedProvBytes, err := readZipEntryBounded(provFile, maxVerifyMetadataBytes)
	if err != nil {
		return fmt.Errorf("%w: read embedded.mobileprovision: %v", ErrResignVerifyFailed, err)
	}
	embeddedSum := sha256.Sum256(embeddedProvBytes)
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(embeddedSum[:])), []byte(serverProvSHA256)) != 1 {
		return fmt.Errorf("%w: embedded.mobileprovision digest mismatch", ErrResignVerifyFailed)
	}

	codeResBytes, err := readZipEntryBounded(codeResFile, maxVerifyMetadataBytes)
	if err != nil {
		return fmt.Errorf("%w: read _CodeSignature/CodeResources: %v", ErrResignVerifyFailed, err)
	}
	var codeResPlist map[string]any
	if _, err := plist.Unmarshal(codeResBytes, &codeResPlist); err != nil || len(codeResPlist) == 0 {
		return fmt.Errorf("%w: invalid or empty _CodeSignature/CodeResources plist", ErrResignVerifyFailed)
	}

	execCandidates := appTopEntries[execName]
	if len(execCandidates) != 1 {
		return fmt.Errorf("%w: expected exactly 1 executable %q in app bundle, found %d", ErrResignVerifyFailed, execName, len(execCandidates))
	}
	execBytes, err := readZipEntryBounded(execCandidates[0], maxVerifyExecutableBytes)
	if err != nil {
		return fmt.Errorf("%w: read Mach-O executable %q: %v", ErrResignVerifyFailed, execName, err)
	}

	// 4. Parse thin or universal (Fat) Mach-O executable and verify EVERY slice.
	slices, err := extractMachOSlices(execBytes)
	if err != nil {
		return fmt.Errorf("%w: parse Mach-O executable: %v", ErrResignVerifyFailed, err)
	}
	if len(slices) == 0 {
		return fmt.Errorf("%w: Mach-O executable contains no architecture slices", ErrResignVerifyFailed)
	}

	if cfg.MaxVerifyWorkBytes > 0 && int64(len(serverLeafPEM))+16<<10 > cfg.MaxVerifyWorkBytes {
		return fmt.Errorf("%w: verify workspace budget too small for server certificate", ErrResignVerifyFailed)
	}
	serverCertFile := filepath.Join(verifyDir, "server-leaf.pem")
	if err := os.WriteFile(serverCertFile, serverLeafPEM, 0o600); err != nil {
		return fmt.Errorf("%w: stage server certificate: %v", ErrResignVerifyFailed, err)
	}

	provTeamEnt, _ := serverProv.Entitlements["com.apple.developer.team-identifier"].(string)
	provTeamEnt = strings.TrimSpace(provTeamEnt)

	for idx, sl := range slices {
		if err := verifyMachOSliceCodeSignature(
			ctx,
			sl,
			infoBytes,
			codeResBytes,
			expectedBundleID,
			expectedSignedAppID,
			provTeamEnt,
			allowedTeamSet,
			configTeamSet,
			serverLeaf,
			serverCertFile,
			verifyDir,
			cfg.MaxVerifyWorkBytes,
		); err != nil {
			return fmt.Errorf("%w: slice #%d: %v", ErrResignVerifyFailed, idx, err)
		}
	}
	return nil
}

type machoSlice struct {
	file *macho.File
	raw  []byte
}

func extractMachOSlices(data []byte) ([]machoSlice, error) {
	if fat, err := macho.NewFatFile(bytes.NewReader(data)); err == nil {
		defer fat.Close()
		out := make([]machoSlice, 0, len(fat.Arches))
		type span struct{ start, end uint64 }
		var seen []span
		for _, arch := range fat.Arches {
			start := uint64(arch.Offset)
			end := start + uint64(arch.Size)
			if end > uint64(len(data)) || arch.Size == 0 || start < 8 {
				return nil, fmt.Errorf("fat architecture slice out of bounds")
			}
			for _, prev := range seen {
				if start < prev.end && prev.start < end {
					return nil, fmt.Errorf("overlapping fat architecture slices")
				}
			}
			seen = append(seen, span{start: start, end: end})
			sliceBytes := data[start:end]
			mf, err := macho.NewFile(bytes.NewReader(sliceBytes))
			if err != nil {
				return nil, fmt.Errorf("invalid Mach-O slice inside fat binary: %w", err)
			}
			out = append(out, machoSlice{file: mf, raw: sliceBytes})
		}
		return out, nil
	}
	mf, err := macho.NewFile(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	return []machoSlice{{file: mf, raw: data}}, nil
}

func verifyMachOSliceCodeSignature(
	ctx context.Context,
	sl machoSlice,
	infoBytes, codeResBytes []byte,
	expectedBundleID, expectedSignedAppID, provTeamEnt string,
	allowedTeamSet, configTeamSet map[string]struct{},
	serverLeaf *x509.Certificate,
	serverCertFile, verifyDir string,
	maxVerifyWorkBytes int64,
) error {
	var (
		foundCodeSig bool
		dataOff      uint32
		dataSize     uint32
	)
	for _, ld := range sl.file.Loads {
		raw := ld.Raw()
		if len(raw) >= 16 && sl.file.ByteOrder.Uint32(raw[0:4]) == lcCodeSignature {
			if foundCodeSig {
				return fmt.Errorf("duplicate LC_CODE_SIGNATURE load command")
			}
			foundCodeSig = true
			dataOff = sl.file.ByteOrder.Uint32(raw[8:12])
			dataSize = sl.file.ByteOrder.Uint32(raw[12:16])
		}
	}
	if !foundCodeSig {
		return fmt.Errorf("missing LC_CODE_SIGNATURE load command")
	}
	sigEnd := uint64(dataOff) + uint64(dataSize)
	if dataSize < 12 || dataSize > maxVerifySuperBlobBytes || sigEnd > uint64(len(sl.raw)) {
		return fmt.Errorf("LC_CODE_SIGNATURE bounds invalid")
	}

	// Per Apple TN3126, verify a unique __LINKEDIT segment contains LC_CODE_SIGNATURE,
	// all non-__LINKEDIT segments lie strictly within [0, dataOff] (with overflow-safe arithmetic),
	// and LC_CODE_SIGNATURE terminates the Mach-O slice (no unhashed executable bytes past signature end).
	linkeditCount := 0
	sliceLen := uint64(len(sl.raw))
	for _, ld := range sl.file.Loads {
		seg, ok := ld.(*macho.Segment)
		if !ok {
			continue
		}
		if seg.Offset > math.MaxUint64-seg.Filesz {
			return fmt.Errorf("Mach-O segment %q file range overflows uint64", seg.Name)
		}
		segEnd := seg.Offset + seg.Filesz
		if segEnd > sliceLen {
			return fmt.Errorf("Mach-O segment %q exceeds slice bounds", seg.Name)
		}
		if seg.Name == "__LINKEDIT" {
			linkeditCount++
			if linkeditCount > 1 {
				return fmt.Errorf("duplicate __LINKEDIT segment")
			}
			if uint64(dataOff) < seg.Offset || sigEnd > segEnd {
				return fmt.Errorf("LC_CODE_SIGNATURE lies outside __LINKEDIT segment")
			}
		} else if seg.Filesz > 0 {
			if seg.Offset > uint64(dataOff) || segEnd > uint64(dataOff) {
				return fmt.Errorf("Mach-O segment %q extends past LC_CODE_SIGNATURE offset", seg.Name)
			}
		}
	}
	if linkeditCount != 1 {
		return fmt.Errorf("Mach-O binary missing required __LINKEDIT segment")
	}
	if trailing := uint64(len(sl.raw)) - sigEnd; trailing > 15 {
		return fmt.Errorf("unexpected unhashed trailing bytes (%d) after LC_CODE_SIGNATURE", trailing)
	} else if trailing > 0 {
		for _, b := range sl.raw[sigEnd:] {
			if b != 0 {
				return fmt.Errorf("non-zero unhashed trailing bytes after LC_CODE_SIGNATURE")
			}
		}
	}

	sb := sl.raw[dataOff : dataOff+dataSize]
	if binary.BigEndian.Uint32(sb[0:4]) != csMagicEmbeddedSignature {
		return fmt.Errorf("invalid CS_SuperBlob magic")
	}
	sbLen := binary.BigEndian.Uint32(sb[4:8])
	sbCount := binary.BigEndian.Uint32(sb[8:12])
	if sbLen < 12 || sbLen > dataSize || sbCount == 0 || sbCount > maxVerifySuperBlobEntries {
		return fmt.Errorf("invalid CS_SuperBlob header")
	}
	if uint64(12)+uint64(sbCount)*8 > uint64(sbLen) {
		return fmt.Errorf("CS_SuperBlob index exceeds length")
	}
	// Any pre-allocated slack between sbLen and dataSize inside LC_CODE_SIGNATURE must be zero-padded.
	for _, b := range sb[sbLen:] {
		if b != 0 {
			return fmt.Errorf("non-zero unhashed data in LC_CODE_SIGNATURE slack space")
		}
	}
	sb = sb[:sbLen]

	var (
		primaryCD []byte
		altCDs    [][]byte
		entBlob   []byte
		sigBlob   []byte
	)
	for i := uint32(0); i < sbCount; i++ {
		idxOff := 12 + i*8
		slotType := binary.BigEndian.Uint32(sb[idxOff : idxOff+4])
		blobOff := binary.BigEndian.Uint32(sb[idxOff+4 : idxOff+8])
		if uint64(blobOff)+8 > uint64(len(sb)) {
			return fmt.Errorf("SuperBlob entry #%d offset out of bounds", i)
		}
		blobMagic := binary.BigEndian.Uint32(sb[blobOff : blobOff+4])
		blobLen := binary.BigEndian.Uint32(sb[blobOff+4 : blobOff+8])
		if blobLen < 8 || uint64(blobOff)+uint64(blobLen) > uint64(len(sb)) {
			return fmt.Errorf("SuperBlob entry #%d length out of bounds", i)
		}
		blob := sb[blobOff : blobOff+blobLen]
		switch {
		case slotType == csSlotCodeDirectory:
			if blobMagic != csMagicCodeDirectory {
				return fmt.Errorf("primary CodeDirectory has invalid magic")
			}
			if primaryCD != nil {
				return fmt.Errorf("duplicate primary CodeDirectory")
			}
			primaryCD = blob
		case slotType >= csSlotAlternateCodeDirStart && slotType < csSlotAlternateCodeDirEnd:
			if blobMagic != csMagicCodeDirectory {
				return fmt.Errorf("alternate CodeDirectory has invalid magic")
			}
			altCDs = append(altCDs, blob)
		case slotType == csSlotEntitlements:
			if blobMagic != csMagicEntitlements {
				return fmt.Errorf("entitlements blob has invalid magic")
			}
			if entBlob != nil {
				return fmt.Errorf("duplicate entitlements blob")
			}
			entBlob = blob
		case slotType == csSlotSignature:
			if blobMagic != csMagicBlobWrapper {
				return fmt.Errorf("signature slot blob has invalid magic")
			}
			if sigBlob != nil {
				return fmt.Errorf("duplicate CMS signature blob")
			}
			sigBlob = blob
		}
	}

	if primaryCD == nil {
		return fmt.Errorf("missing primary CodeDirectory")
	}
	if entBlob == nil {
		return fmt.Errorf("missing signed CSSLOT_ENTITLEMENTS blob")
	}
	if sigBlob == nil || len(sigBlob) <= 8 {
		return fmt.Errorf("missing or empty CMS signature slot (ad-hoc unsigned binary)")
	}

	// Verify signed entitlements (Apple QA1879: compare actual signed app entitlements against embedded profile).
	var entMap map[string]any
	if _, err := plist.Unmarshal(entBlob[8:], &entMap); err != nil {
		return fmt.Errorf("parse signed entitlements plist: %w", err)
	}
	signedAppID, _ := entMap["application-identifier"].(string)
	if strings.TrimSpace(signedAppID) != expectedSignedAppID {
		return fmt.Errorf("signed application-identifier %q does not match profile-bound target %q", signedAppID, expectedSignedAppID)
	}
	signedTeamEnt, _ := entMap["com.apple.developer.team-identifier"].(string)
	signedTeamEnt = strings.TrimSpace(signedTeamEnt)
	if signedTeamEnt != "" {
		if _, ok := allowedTeamSet[signedTeamEnt]; !ok {
			return fmt.Errorf("signed com.apple.developer.team-identifier %q mismatches profile TeamIdentifier", signedTeamEnt)
		}
		if configTeamSet != nil {
			if _, ok := configTeamSet[signedTeamEnt]; !ok {
				return fmt.Errorf("signed com.apple.developer.team-identifier %q is not in authorized teams", signedTeamEnt)
			}
		}
	}
	if provTeamEnt != "" && signedTeamEnt != provTeamEnt {
		return fmt.Errorf("signed com.apple.developer.team-identifier %q does not match profile entitlement %q", signedTeamEnt, provTeamEnt)
	}

	// Verify primary CodeDirectory and all alternate CodeDirectories.
	allCDs := append([][]byte{primaryCD}, altCDs...)
	for i, cd := range allCDs {
		if err := verifyCodeDirectory(
			cd,
			sl.raw,
			dataOff,
			infoBytes,
			codeResBytes,
			entBlob,
			expectedBundleID,
			signedTeamEnt,
			allowedTeamSet,
			configTeamSet,
		); err != nil {
			return fmt.Errorf("CodeDirectory #%d: %w", i, err)
		}
	}

	// Cryptographically verify detached DER CMS signature over primary CodeDirectory raw bytes.
	if err := verifyCMSCodeSignature(ctx, primaryCD, sigBlob[8:], serverLeaf, serverCertFile, verifyDir, maxVerifyWorkBytes); err != nil {
		return err
	}
	return nil
}

func verifyCodeDirectory(
	cd, sliceBytes []byte,
	sigDataOff uint32,
	infoBytes, codeResBytes, entBlob []byte,
	expectedBundleID, signedTeamEnt string,
	allowedTeamSet, configTeamSet map[string]struct{},
) error {
	if len(cd) < 44 {
		return fmt.Errorf("truncated CodeDirectory header")
	}
	if binary.BigEndian.Uint32(cd[0:4]) != csMagicCodeDirectory {
		return fmt.Errorf("invalid CodeDirectory magic")
	}
	cdLen := binary.BigEndian.Uint32(cd[4:8])
	if int(cdLen) != len(cd) {
		return fmt.Errorf("CodeDirectory length mismatch")
	}
	version := binary.BigEndian.Uint32(cd[8:12])
	hashOffset := binary.BigEndian.Uint32(cd[16:20])
	identOffset := binary.BigEndian.Uint32(cd[20:24])
	nSpecialSlots := binary.BigEndian.Uint32(cd[24:28])
	nCodeSlots := binary.BigEndian.Uint32(cd[28:32])
	codeLimit := binary.BigEndian.Uint32(cd[32:36])
	hashSize := int(cd[36])
	hashType := cd[37]
	pageSizeShift := cd[39]

	ident, err := readCStr(cd, identOffset)
	if err != nil {
		return fmt.Errorf("read CodeDirectory ident: %w", err)
	}
	if ident != expectedBundleID {
		return fmt.Errorf("CodeDirectory ident %q does not match expected bundle id %q", ident, expectedBundleID)
	}

	// Require TeamIdentifier in CodeDirectory (version >= 0x20200, standard for all Apple/zsign non-adhoc signatures).
	if version < 0x20200 || len(cd) < 52 {
		return fmt.Errorf("CodeDirectory version 0x%x does not carry TeamIdentifier", version)
	}
	teamOffset := binary.BigEndian.Uint32(cd[48:52])
	if teamOffset == 0 {
		return fmt.Errorf("CodeDirectory missing TeamIdentifier")
	}
	teamID, err := readCStr(cd, teamOffset)
	if err != nil || teamID == "" {
		return fmt.Errorf("invalid CodeDirectory TeamIdentifier")
	}
	if _, ok := allowedTeamSet[teamID]; !ok {
		return fmt.Errorf("CodeDirectory TeamIdentifier %q not authorized by provisioning profile", teamID)
	}
	if configTeamSet != nil {
		if _, ok := configTeamSet[teamID]; !ok {
			return fmt.Errorf("CodeDirectory TeamIdentifier %q not in allowed teams", teamID)
		}
	}
	if signedTeamEnt != "" && teamID != signedTeamEnt {
		return fmt.Errorf("CodeDirectory TeamIdentifier %q mismatches signed entitlement %q", teamID, signedTeamEnt)
	}

	newHash, expectedHashSize, err := csHashFunc(hashType)
	if err != nil {
		return err
	}
	if hashSize != expectedHashSize {
		return fmt.Errorf("CodeDirectory hashSize %d mismatches hashType %d", hashSize, hashType)
	}

	// Special slots -1 (Info.plist), -3 (CodeResources), -5 (Entitlements) sit at hashOffset - k*hashSize.
	if nSpecialSlots < 5 {
		return fmt.Errorf("CodeDirectory has fewer than 5 special slots (%d)", nSpecialSlots)
	}
	if uint64(hashOffset) < uint64(nSpecialSlots)*uint64(hashSize) {
		return fmt.Errorf("CodeDirectory hashOffset underflows special slots")
	}
	if uint64(hashOffset)+uint64(nCodeSlots)*uint64(hashSize) > uint64(len(cd)) {
		return fmt.Errorf("CodeDirectory code slots exceed blob length")
	}

	checkSpecialSlot := func(slotNum uint32, label string, content []byte) error {
		slotOff := int(hashOffset) - int(slotNum)*hashSize
		want := cd[slotOff : slotOff+hashSize]
		got := computeCSHash(newHash, hashSize, content)
		if subtle.ConstantTimeCompare(want, got) != 1 {
			return fmt.Errorf("CodeDirectory special slot -%d (%s) digest mismatch", slotNum, label)
		}
		return nil
	}
	if err := checkSpecialSlot(1, "Info.plist", infoBytes); err != nil {
		return err
	}
	if err := checkSpecialSlot(3, "CodeResources", codeResBytes); err != nil {
		return err
	}
	if err := checkSpecialSlot(5, "Entitlements", entBlob); err != nil {
		return err
	}

	// Verify code page hashes cover EVERY executable byte up to LC_CODE_SIGNATURE (Apple TN3126: codeLimit == sigDataOff).
	effectiveCodeLimit := uint64(codeLimit)
	if effectiveCodeLimit == 0 && version >= 0x20300 && len(cd) >= 64 {
		effectiveCodeLimit = binary.BigEndian.Uint64(cd[56:64])
	}
	if effectiveCodeLimit == 0 || effectiveCodeLimit != uint64(sigDataOff) || effectiveCodeLimit > uint64(len(sliceBytes)) {
		return fmt.Errorf("CodeDirectory codeLimit %d must exactly match LC_CODE_SIGNATURE offset %d", effectiveCodeLimit, sigDataOff)
	}
	if pageSizeShift > 24 {
		return fmt.Errorf("CodeDirectory pageSizeShift %d out of bounds", pageSizeShift)
	}
	if pageSizeShift == 0 {
		if nCodeSlots != 1 {
			return fmt.Errorf("CodeDirectory unpaged binary must have 1 code slot, got %d", nCodeSlots)
		}
		got := computeCSHash(newHash, hashSize, sliceBytes[:effectiveCodeLimit])
		want := cd[hashOffset : int(hashOffset)+hashSize]
		if subtle.ConstantTimeCompare(want, got) != 1 {
			return fmt.Errorf("CodeDirectory unpaged code digest mismatch")
		}
	} else {
		pageSize := uint64(1) << pageSizeShift
		expectedSlots := (effectiveCodeLimit + pageSize - 1) / pageSize
		if uint64(nCodeSlots) != expectedSlots {
			return fmt.Errorf("CodeDirectory nCodeSlots %d != expected %d", nCodeSlots, expectedSlots)
		}
		for i := uint64(0); i < expectedSlots; i++ {
			start := i * pageSize
			end := start + pageSize
			if end > effectiveCodeLimit {
				end = effectiveCodeLimit
			}
			got := computeCSHash(newHash, hashSize, sliceBytes[start:end])
			slotOff := int(hashOffset) + int(i)*hashSize
			want := cd[slotOff : slotOff+hashSize]
			if subtle.ConstantTimeCompare(want, got) != 1 {
				return fmt.Errorf("CodeDirectory code page #%d digest mismatch", i)
			}
		}
	}
	return nil
}

func verifyCMSCodeSignature(
	ctx context.Context,
	primaryCD, cmsDER []byte,
	serverLeaf *x509.Certificate,
	serverCertFile, verifyDir string,
	maxVerifyWorkBytes int64,
) error {
	opensslBin, err := exec.LookPath("openssl")
	if err != nil {
		return fmt.Errorf("openssl is required to verify CMS code signature")
	}

	cdPath := filepath.Join(verifyDir, "cd.bin")
	sigPath := filepath.Join(verifyDir, "sig.der")
	signersOutPath := filepath.Join(verifyDir, "verified-signers.pem")
	// Remove any prior slice scratch files BEFORE measuring verifyDir so transient peak disk usage
	// never overlaps old and new slice files.
	_ = os.Remove(cdPath)
	_ = os.Remove(sigPath)
	_ = os.Remove(signersOutPath)
	defer func() {
		_ = os.Remove(cdPath)
		_ = os.Remove(sigPath)
		_ = os.Remove(signersOutPath)
	}()

	var signerOutCap int64
	if maxVerifyWorkBytes > 0 {
		existingBytes := zsignDirSize(verifyDir)
		const minSignerPEMCap = int64(8 << 10)
		const maxSignerPEMCap = int64(32 << 10)
		remaining := maxVerifyWorkBytes - existingBytes - int64(len(primaryCD)) - int64(len(cmsDER))
		if remaining < minSignerPEMCap {
			return fmt.Errorf("code signature verify scratch exceeds reserved workspace budget")
		}
		signerOutCap = remaining
		if signerOutCap > maxSignerPEMCap {
			signerOutCap = maxSignerPEMCap
		}
	}

	if err := os.WriteFile(cdPath, primaryCD, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(sigPath, cmsDER, 0o600); err != nil {
		return err
	}

	runCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	// -noverify checks full cryptographic CMS digest + signature over cd.bin without requiring
	// Apple WWDR root certificates in the container trust store; we then strictly verify that
	// every returned signer certificate matches serverLeaf bit-for-bit.
	cmsArgs := []string{
		"cms", "-verify",
		"-inform", "DER",
		"-binary",
		"-in", sigPath,
		"-content", cdPath,
		"-certfile", serverCertFile,
		"-noverify",
		"-signer", signersOutPath,
		"-out", os.DevNull,
	}
	cmd, err := buildZSignCommand(runCtx, opensslBin, cmsArgs, signerOutCap)
	if err != nil {
		return fmt.Errorf("enforce CMS verify resource limit: %w", err)
	}
	configureChildProcessGroup(cmd)
	cmd.Cancel = func() error {
		killChildProcessGroup(cmd)
		return nil
	}
	cmd.WaitDelay = 2 * time.Second
	cmd.Env = sanitizedSubprocessEnv(verifyDir)
	out := &limitedBuffer{max: 16 << 10}
	cmd.Stdout = out
	cmd.Stderr = out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("CMS cryptographic signature verification failed")
	}

	signerPEMBytes, err := os.ReadFile(signersOutPath)
	if err != nil {
		return fmt.Errorf("read verified CMS signer certificate: %w", err)
	}
	verifiedCerts, err := parseAllPEMCerts(signerPEMBytes)
	if err != nil || len(verifiedCerts) == 0 {
		return fmt.Errorf("no valid signer certificate extracted from CMS signature")
	}
	for _, vc := range verifiedCerts {
		if !bytes.Equal(vc.Raw, serverLeaf.Raw) {
			return fmt.Errorf("CMS signer certificate does not match configured server signing certificate")
		}
	}
	return nil
}

func loadServerLeafCert(ctx context.Context, cfg ZSignConfig, verifyDir string) (*x509.Certificate, []byte, error) {
	var certPEM []byte
	switch {
	case cfg.CertPath != "":
		raw, err := os.ReadFile(cfg.CertPath)
		if err != nil {
			return nil, nil, err
		}
		certPEM = raw

	default:
		// Check if P12Path itself already contains PEM certificate block(s).
		raw, err := os.ReadFile(cfg.P12Path)
		if err != nil {
			return nil, nil, err
		}
		if bytes.Contains(raw, []byte("-----BEGIN CERTIFICATE-----")) {
			certPEM = raw
		} else {
			// Extract ONLY client/leaf certificate (-nokeys -clcerts) from .p12 inside verifyDir without writing private key.
			leafPath := filepath.Join(verifyDir, "leaf.pem")
			leafCap := int64(32 << 10)
			if cfg.MaxVerifyWorkBytes > 0 && cfg.MaxVerifyWorkBytes/2 < leafCap {
				leafCap = cfg.MaxVerifyWorkBytes / 2
			}
			if err := extractLeafCertFromP12(ctx, cfg.P12Path, cfg.P12Password, leafPath, verifyDir, leafCap); err != nil {
				return nil, nil, err
			}
			certPEM, err = os.ReadFile(leafPath)
			if err != nil {
				return nil, nil, err
			}
			// Remove temporary leaf.pem now that it is in memory so verifyDir stays minimal.
			_ = os.Remove(leafPath)
		}
	}

	certs, err := parseAllPEMCerts(certPEM)
	if err != nil || len(certs) == 0 {
		return nil, nil, fmt.Errorf("no X.509 certificate found in server signing credentials")
	}
	leaf := certs[0]
	for _, c := range certs {
		if !c.IsCA {
			leaf = c
			break
		}
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
	return leaf, leafPEM, nil
}

func extractLeafCertFromP12(ctx context.Context, p12Path, password, certOut, workDir string, maxOutBytes int64) error {
	opensslBin, err := exec.LookPath("openssl")
	if err != nil {
		return fmt.Errorf("openssl is required to inspect .p12 signing certificate")
	}
	run := func(extraArgs []string) error {
		if f, err := os.OpenFile(certOut, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600); err != nil {
			return err
		} else {
			_ = f.Close()
		}
		pr, pw, err := os.Pipe()
		if err != nil {
			return err
		}
		defer pr.Close()

		args := append([]string{"pkcs12", "-in", p12Path, "-passin", "fd:3", "-nokeys", "-clcerts"}, extraArgs...)
		args = append(args, "-out", certOut)
		runCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		cmd, cmdErr := buildZSignCommand(runCtx, opensslBin, args, maxOutBytes)
		if cmdErr != nil {
			_ = pw.Close()
			return fmt.Errorf("enforce pkcs12 extraction resource limit: %w", cmdErr)
		}
		configureChildProcessGroup(cmd)
		cmd.Cancel = func() error {
			killChildProcessGroup(cmd)
			return nil
		}
		cmd.WaitDelay = 2 * time.Second
		cmd.Env = sanitizedSubprocessEnv(workDir)
		cmd.ExtraFiles = []*os.File{pr}
		out := &limitedBuffer{max: 16 << 10}
		cmd.Stdout = out
		cmd.Stderr = out

		if err := cmd.Start(); err != nil {
			_ = pw.Close()
			return err
		}
		_, wErr := io.WriteString(pw, password+"\n")
		cErr := pw.Close()
		waitErr := cmd.Wait()
		if wErr != nil || cErr != nil || waitErr != nil {
			return fmt.Errorf("openssl pkcs12 leaf certificate extraction failed")
		}
		return nil
	}
	if err := run(nil); err != nil {
		if err2 := run([]string{"-legacy"}); err2 != nil {
			return err2
		}
	}
	return nil
}

func parseAllPEMCerts(data []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	rest := data
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

func readCStr(buf []byte, off uint32) (string, error) {
	if int(off) >= len(buf) {
		return "", fmt.Errorf("string offset out of bounds")
	}
	rel := bytes.IndexByte(buf[off:], 0)
	if rel < 0 {
		return "", fmt.Errorf("unterminated C string")
	}
	return string(buf[off : int(off)+rel]), nil
}

func csHashFunc(hashType byte) (func() hash.Hash, int, error) {
	switch hashType {
	case csHashTypeSHA1:
		return sha1.New, sha1.Size, nil
	case csHashTypeSHA256:
		return sha256.New, sha256.Size, nil
	case csHashTypeSHA256Trunc:
		return sha256.New, 20, nil
	case csHashTypeSHA384:
		return sha512.New384, sha512.Size384, nil
	default:
		return nil, 0, fmt.Errorf("unsupported CodeDirectory hashType %d", hashType)
	}
}

func computeCSHash(newHash func() hash.Hash, outLen int, content []byte) []byte {
	h := newHash()
	_, _ = h.Write(content)
	sum := h.Sum(nil)
	return sum[:outLen]
}

func readZipEntryBounded(f *zip.File, maxBytes int64) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("zip entry %q exceeds limit (%d bytes)", f.Name, maxBytes)
	}
	return data, nil
}
