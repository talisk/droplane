package auth

import (
	"encoding/hex"
	"strings"
	"testing"
)

func TestLongAndLegacyRecoveryCodes(t *testing.T) {
	t.Parallel()
	codes, stored, err := GenerateRecoveryCodes(8)
	if err != nil {
		t.Fatal(err)
	}
	for _, code := range codes {
		if len(code) != 19 || code[4] != '-' || code[9] != '-' || code[14] != '-' {
			t.Fatal("expected four 4-character groups")
		}
	}
	salt := []byte("legacy-test-salt")
	legacy := hex.EncodeToString(salt) + "$" + hashRecoveryCode("ABCD-2345", salt)
	stored = append(stored, legacy)
	for _, raw := range []string{"abcd 2345", strings.ReplaceAll(codes[0], "-", "")} {
		ok, next := VerifyAndConsumeRecoveryCode(raw, stored)
		if !ok || len(next) != len(stored)-1 {
			t.Fatal("expected one code consumed")
		}
		if ok, _ := VerifyAndConsumeRecoveryCode(raw, next); ok {
			t.Fatal("code reused")
		}
		stored = next
	}
}
