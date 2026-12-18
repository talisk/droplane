package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	totpPeriodSeconds = 30
	totpDigits        = 6
)

var totpBase32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateTOTPSecret generates a 160-bit Base32-encoded secret suitable for RFC 6238 TOTP.
func GenerateTOTPSecret() (string, error) {
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return totpBase32.EncodeToString(raw), nil
}

// FormatSecretGrouped inserts spaces every 4 characters for readable manual authenticator entry.
func FormatSecretGrouped(secret string) string {
	s := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secret), " ", ""))
	var parts []string
	for i := 0; i < len(s); i += 4 {
		end := i + 4
		if end > len(s) {
			end = len(s)
		}
		parts = append(parts, s[i:end])
	}
	return strings.Join(parts, " ")
}

// TOTPURI builds the standard otpauth:// URI for authenticator app QR enrollment.
func TOTPURI(issuer, account, secret string) string {
	if issuer == "" {
		issuer = "Droplane"
	}
	label := url.PathEscape(issuer) + ":" + url.PathEscape(account)
	q := url.Values{}
	q.Set("secret", strings.ToUpper(strings.TrimSpace(secret)))
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", "6")
	q.Set("period", "30")
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// GenerateTOTPCode generates a 6-digit RFC 6238 TOTP code for secret at timestamp at.
func GenerateTOTPCode(secret string, at time.Time) (string, int64, error) {
	key, err := decodeTOTPSecret(secret)
	if err != nil {
		return "", 0, err
	}
	step := at.UTC().Unix() / totpPeriodSeconds
	code := hotpSHA1(key, uint64(step))
	return fmt.Sprintf("%06d", code), step, nil
}

// VerifyTOTPCode validates a 6-digit TOTP code within ±1 step (±30s) and enforces
// replay protection by rejecting any matched step <= lastUsedStep.
func VerifyTOTPCode(secret, code string, now time.Time, lastUsedStep int64) (bool, int64) {
	cleaned := sanitizeTOTPCode(code)
	if len(cleaned) != totpDigits {
		return false, 0
	}
	key, err := decodeTOTPSecret(secret)
	if err != nil {
		return false, 0
	}
	curStep := now.UTC().Unix() / totpPeriodSeconds
	var matchedStep int64
	matched := false
	for _, delta := range []int64{-1, 0, 1} {
		step := curStep + delta
		if step < 0 {
			continue
		}
		expected := fmt.Sprintf("%06d", hotpSHA1(key, uint64(step)))
		if subtle.ConstantTimeCompare([]byte(cleaned), []byte(expected)) == 1 {
			if !matched {
				matched = true
				matchedStep = step
			}
		}
	}
	if !matched {
		return false, 0
	}
	if lastUsedStep > 0 && matchedStep <= lastUsedStep {
		return false, 0
	}
	return true, matchedStep
}

func decodeTOTPSecret(secret string) ([]byte, error) {
	norm := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secret), " ", ""))
	norm = strings.TrimRight(norm, "=")
	if norm == "" {
		return nil, fmt.Errorf("empty totp secret")
	}
	key, err := totpBase32.DecodeString(norm)
	if err != nil || len(key) < 10 {
		return nil, fmt.Errorf("invalid totp secret")
	}
	return key, nil
}

func sanitizeTOTPCode(raw string) string {
	var b strings.Builder
	for _, r := range raw {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func hotpSHA1(key []byte, counter uint64) uint32 {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	binCode := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	return binCode % 1_000_000
}
