package auth

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

const (
	// PBKDF2Iterations follows OWASP PBKDF2-HMAC-SHA256 guidance while remaining
	// zero-allocation friendly on low-RAM VPS hosts (no Argon2 OOM risk).
	PBKDF2Iterations = 600_000
	minPasswordLen   = 10
	maxPasswordLen   = 256
)

const recoveryAlphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"

// HashPassword hashes a plaintext password into PHC format:
// $pbkdf2-sha256$i=600000$<base64-salt>$<base64-key>
func HashPassword(password string) (string, error) {
	if len(password) < minPasswordLen {
		return "", fmt.Errorf("password must be at least %d characters", minPasswordLen)
	}
	if len(password) > maxPasswordLen {
		return "", fmt.Errorf("password must be at most %d characters", maxPasswordLen)
	}
	return hashPasswordWithIterations(password, PBKDF2Iterations)
}

func hashPasswordWithIterations(password string, iterations int) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate salt: %w", err)
	}
	dk, err := pbkdf2.Key(sha256.New, password, salt, iterations, 32)
	if err != nil {
		return "", fmt.Errorf("derive password key: %w", err)
	}
	return fmt.Sprintf("$pbkdf2-sha256$i=%d$%s$%s",
		iterations,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(dk),
	), nil
}

// VerifyPassword verifies a plaintext password against an encoded PHC hash.
func VerifyPassword(password, encoded string) bool {
	if password == "" || len(password) > maxPasswordLen {
		return false
	}
	parts := strings.Split(strings.TrimSpace(encoded), "$")
	// Expected: ["", "pbkdf2-sha256", "i=<n>", "<salt>", "<hash>"]
	if len(parts) != 5 || parts[0] != "" || parts[1] != "pbkdf2-sha256" || !strings.HasPrefix(parts[2], "i=") {
		return false
	}
	iter, err := strconv.Atoi(strings.TrimPrefix(parts[2], "i="))
	if err != nil || iter < 10_000 || iter > 5_000_000 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || len(salt) < 8 {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(want) < 16 {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, password, salt, iter, len(want))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(got, want) == 1
}

// IsValidPasswordHash checks whether s is a syntactically valid encoded password hash.
func IsValidPasswordHash(encoded string) bool {
	parts := strings.Split(strings.TrimSpace(encoded), "$")
	if len(parts) != 5 || parts[0] != "" || parts[1] != "pbkdf2-sha256" || !strings.HasPrefix(parts[2], "i=") {
		return false
	}
	iter, err := strconv.Atoi(strings.TrimPrefix(parts[2], "i="))
	if err != nil || iter < 10_000 || iter > 5_000_000 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || len(salt) < 8 {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[4])
	return err == nil && len(want) >= 16
}

// GenerateRecoveryCodes generates count 80-bit XXXX-XXXX-XXXX-XXXX one-time recovery codes
// and returns both the plaintext codes (shown once) and salted SHA-256 hashes for storage.
func GenerateRecoveryCodes(count int) (plain []string, hashes []string, err error) {
	if count <= 0 {
		count = 8
	}
	plain = make([]string, 0, count)
	hashes = make([]string, 0, count)
	buf := make([]byte, 16)
	for i := 0; i < count; i++ {
		if _, err := rand.Read(buf); err != nil {
			return nil, nil, err
		}
		chars := make([]byte, len(buf))
		for j, b := range buf {
			chars[j] = recoveryAlphabet[int(b)%len(recoveryAlphabet)]
		}
		code := normalizeRecoveryCode(string(chars))
		salt := make([]byte, 12)
		if _, err := rand.Read(salt); err != nil {
			return nil, nil, err
		}
		h := hashRecoveryCode(code, salt)
		plain = append(plain, code)
		hashes = append(hashes, hex.EncodeToString(salt)+"$"+h)
	}
	return plain, hashes, nil
}

// VerifyAndConsumeRecoveryCode checks input against stored salted hashes and returns
// matched=true plus the remaining hashes with the consumed entry removed.
func VerifyAndConsumeRecoveryCode(input string, storedHashes []string) (bool, []string) {
	norm := normalizeRecoveryCode(input)
	if norm == "" || len(storedHashes) == 0 {
		return false, storedHashes
	}
	matchedIdx := -1
	for i, entry := range storedHashes {
		saltHex, wantHex, ok := strings.Cut(entry, "$")
		if !ok {
			continue
		}
		salt, err := hex.DecodeString(saltHex)
		if err != nil || len(salt) < 8 {
			continue
		}
		gotHex := hashRecoveryCode(norm, salt)
		if subtle.ConstantTimeCompare([]byte(gotHex), []byte(wantHex)) == 1 && matchedIdx < 0 {
			matchedIdx = i
		}
	}
	if matchedIdx < 0 {
		return false, storedHashes
	}
	rem := make([]string, 0, len(storedHashes)-1)
	rem = append(rem, storedHashes[:matchedIdx]...)
	rem = append(rem, storedHashes[matchedIdx+1:]...)
	return true, rem
}

func normalizeRecoveryCode(raw string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(strings.TrimSpace(raw)) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	s := b.String()
	switch len(s) {
	case 8: // Codes issued before the format change remain valid until used or rotated.
		return s[:4] + "-" + s[4:]
	case 16:
		return s[:4] + "-" + s[4:8] + "-" + s[8:12] + "-" + s[12:]
	default:
		return ""
	}
}

func hashRecoveryCode(normCode string, salt []byte) string {
	h := sha256.New()
	h.Write(salt)
	h.Write([]byte(":"))
	h.Write([]byte(normCode))
	return hex.EncodeToString(h.Sum(nil))
}

// HashOpaqueToken hashes an opaque session token with SHA-256 for database storage.
func HashOpaqueToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// RandomTokenBase64URL returns a cryptographically random URL-safe token of n random bytes.
func RandomTokenBase64URL(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// NormalizeUsername validates and normalizes an admin username.
func NormalizeUsername(raw string) (string, error) {
	u := strings.TrimSpace(raw)
	if len(u) < 2 || len(u) > 64 {
		return "", fmt.Errorf("username must be 2-64 characters")
	}
	for _, r := range u {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' || r == '@'
		if !ok {
			return "", fmt.Errorf("username contains unsupported characters")
		}
	}
	return u, nil
}

// IsSecretPlaceholder rejects sample credentials and unexpanded template variables.
func IsSecretPlaceholder(raw string) bool {
	lower := strings.ToLower(raw)
	for _, bad := range []string{
		"replace_with", "replace-with", "changeme", "change_me", "change-me",
		"your-token", "your_token", "placeholder", "insert_", "secret_here",
		"todo_replace", "<", ">", "random-48-hex-chars", "random_48_hex_chars",
		"your-secret", "your_secret", "replace_me", "replace-me", "put-your-", "${", "$(",
	} {
		if strings.Contains(lower, bad) {
			return true
		}
	}
	return false
}
