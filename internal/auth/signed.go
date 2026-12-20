package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

const sealedSecretPrefix = "enc:v1:"

type sealedEnvelope struct {
	Exp     int64           `json:"exp"`
	Payload json.RawMessage `json:"p"`
}

func deriveAEADKey(secret, purpose string) []byte {
	h := sha256.New()
	h.Write([]byte("droplane-aead-v1:"))
	h.Write([]byte(purpose))
	h.Write([]byte(":"))
	h.Write([]byte(secret))
	return h.Sum(nil) // 32 bytes -> AES-256
}

// SealJSON encrypts and authenticates payload with AES-256-GCM bound to purpose and TTL.
func SealJSON(secret, purpose string, payload any, now time.Time, ttl time.Duration) (string, error) {
	inner, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	envBytes, err := json.Marshal(sealedEnvelope{
		Exp:     now.UTC().Add(ttl).Unix(),
		Payload: inner,
	})
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(deriveAEADKey(secret, purpose))
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, envBytes, []byte(purpose))
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

// OpenJSON decrypts, authenticates, checks expiration, and decodes a token produced by SealJSON.
func OpenJSON(secret, purpose, raw string, now time.Time, dst any) error {
	if raw == "" {
		return fmt.Errorf("empty token")
	}
	data, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return fmt.Errorf("decode token: %w", err)
	}
	block, err := aes.NewCipher(deriveAEADKey(secret, purpose))
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	if len(data) <= gcm.NonceSize() {
		return fmt.Errorf("truncated token")
	}
	nonce, ciphertext := data[:gcm.NonceSize()], data[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ciphertext, []byte(purpose))
	if err != nil {
		return fmt.Errorf("invalid token signature")
	}
	var env sealedEnvelope
	if err := json.Unmarshal(plain, &env); err != nil {
		return fmt.Errorf("decode envelope: %w", err)
	}
	if now.UTC().Unix() > env.Exp {
		return fmt.Errorf("token expired")
	}
	if err := json.Unmarshal(env.Payload, dst); err != nil {
		return fmt.Errorf("decode payload: %w", err)
	}
	return nil
}

// IsSealedSecret reports whether stored holds an encrypted secret produced by SealSecret.
func IsSealedSecret(stored string) bool {
	return strings.HasPrefix(stored, sealedSecretPrefix)
}

// SealSecret encrypts a plaintext secret string at rest using AES-256-GCM bound to purpose.
func SealSecret(key, purpose, plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	block, err := aes.NewCipher(deriveAEADKey(key, purpose))
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plaintext), []byte(purpose))
	return sealedSecretPrefix + base64.RawURLEncoding.EncodeToString(sealed), nil
}

// OpenSecret decrypts a secret stored by SealSecret.
// Legacy plaintext values without the enc:v1: prefix are returned as-is for transparent migration.
func OpenSecret(key, purpose, stored string) (string, error) {
	if stored == "" {
		return "", nil
	}
	if !strings.HasPrefix(stored, sealedSecretPrefix) {
		return stored, nil
	}
	data, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(stored, sealedSecretPrefix))
	if err != nil {
		return "", fmt.Errorf("decode sealed secret: %w", err)
	}
	block, err := aes.NewCipher(deriveAEADKey(key, purpose))
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(data) <= gcm.NonceSize() {
		return "", fmt.Errorf("truncated sealed secret")
	}
	nonce, ciphertext := data[:gcm.NonceSize()], data[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ciphertext, []byte(purpose))
	if err != nil {
		return "", fmt.Errorf("decrypt sealed secret: %w", err)
	}
	return string(plain), nil
}
