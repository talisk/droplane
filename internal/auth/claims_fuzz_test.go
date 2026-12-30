package auth

import (
	"encoding/json"
	"strings"
	"testing"
)

// Exercise the different JSON claim types that OIDC providers send. UserInfo
// must never confer verification on an address supplied by the ID token.
func FuzzOIDCClaimPairing(f *testing.F) {
	f.Add(`{"email":"qa@example.test","groups":["qa"]}`, `{"email_verified":true}`)
	f.Add(`{"email_verified":true}`, `{"email":"tester@example.test","groups":"qa"}`)
	f.Add(`{"email":"qa@example.test","email_verified":false}`, `{"email":"qa@example.test","email_verified":true}`)
	f.Fuzz(func(t *testing.T, token, userInfo string) {
		if len(token)+len(userInfo) > 16384 {
			return
		}
		var a, b map[string]any
		if json.Unmarshal([]byte(token), &a) != nil || json.Unmarshal([]byte(userInfo), &b) != nil {
			return
		}
		id := new(OIDCIdentity)
		mergeOIDCClaims(id, a, true)
		mergeOIDCClaims(id, b, false)
		if id.EmailVerified == nil || !*id.EmailVerified {
			return
		}
		src := a
		if email, _ := a["email"].(string); strings.TrimSpace(email) == "" {
			src = b
		}
		email, _ := src["email"].(string)
		if id.Email == "" || id.Email != strings.TrimSpace(email) || src["email_verified"] != true {
			t.Fatal("verification and email did not originate in the same response")
		}
	})
}
