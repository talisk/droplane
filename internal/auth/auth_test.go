package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPasswordHashAndRecoveryCodes(t *testing.T) {
	if _, err := HashPassword("short"); err == nil {
		t.Fatal("expected short password rejection")
	}
	hash, err := hashPasswordWithIterations("MyStrongPassword!2026", 10_000)
	if err != nil {
		t.Fatalf("hash failed: %v", err)
	}
	if !IsValidPasswordHash(hash) {
		t.Fatalf("expected valid hash format: %s", hash)
	}
	if !VerifyPassword("MyStrongPassword!2026", hash) {
		t.Fatal("expected matching password to verify")
	}
	if VerifyPassword("WrongPassword!2026", hash) {
		t.Fatal("expected wrong password to fail")
	}
	if VerifyPassword("MyStrongPassword!2026", "$pbkdf2-sha256$i=999999999$abc$def") {
		t.Fatal("expected excessive iteration count rejected")
	}

	plain, hashes, err := GenerateRecoveryCodes(8)
	if err != nil || len(plain) != 8 || len(hashes) != 8 {
		t.Fatalf("GenerateRecoveryCodes failed: len=%d/%d err=%v", len(plain), len(hashes), err)
	}
	ok, rem := VerifyAndConsumeRecoveryCode(strings.ToLower(strings.ReplaceAll(plain[3], "-", " ")), hashes)
	if !ok || len(rem) != 7 {
		t.Fatalf("expected recovery code match and consumption: ok=%v rem=%d", ok, len(rem))
	}
	// Reusing the same recovery code must fail.
	if ok2, _ := VerifyAndConsumeRecoveryCode(plain[3], rem); ok2 {
		t.Fatal("expected consumed recovery code to be rejected")
	}
}

func TestTOTPGenerateVerifyAndReplayProtection(t *testing.T) {
	secret, err := GenerateTOTPSecret()
	if err != nil || len(secret) < 20 {
		t.Fatalf("GenerateTOTPSecret failed: %q err=%v", secret, err)
	}
	uri := TOTPURI("Droplane", "admin", secret)
	if !strings.HasPrefix(uri, "otpauth://totp/Droplane:admin?") || !strings.Contains(uri, "secret="+secret) {
		t.Fatalf("unexpected TOTP URI: %s", uri)
	}

	now := time.Date(2026, 12, 18, 16, 0, 15, 0, time.UTC)
	code, step, err := GenerateTOTPCode(secret, now)
	if err != nil || len(code) != 6 {
		t.Fatalf("GenerateTOTPCode failed: %q err=%v", code, err)
	}
	if ok, matchedStep := VerifyTOTPCode(secret, code, now, 0); !ok || matchedStep != step {
		t.Fatalf("expected TOTP verify ok at current step, got ok=%v step=%d", ok, matchedStep)
	}
	// Skew ±30s accepted
	if ok, _ := VerifyTOTPCode(secret, code, now.Add(25*time.Second), 0); !ok {
		t.Fatal("expected TOTP valid within +1 step skew")
	}
	// Replay of same or earlier step must be rejected
	if ok, _ := VerifyTOTPCode(secret, code, now, step); ok {
		t.Fatal("expected replay at same step to be rejected")
	}
	// Next 30s window accepted
	nextTime := now.Add(30 * time.Second)
	nextCode, nextStep, _ := GenerateTOTPCode(secret, nextTime)
	if ok, gotStep := VerifyTOTPCode(secret, nextCode, nextTime, step); !ok || gotStep != nextStep {
		t.Fatalf("expected next step code accepted, got ok=%v step=%d", ok, gotStep)
	}
}

func TestSealedCookiesAndLoginLimiter(t *testing.T) {
	now := time.Date(2026, 12, 18, 16, 0, 0, 0, time.UTC)
	type sample struct{ User string }
	tok, err := SealJSON("server-secret-key", "test-purpose", sample{User: "alice"}, now, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	var out sample
	if err := OpenJSON("server-secret-key", "test-purpose", tok, now.Add(2*time.Minute), &out); err != nil || out.User != "alice" {
		t.Fatalf("OpenJSON failed: out=%+v err=%v", out, err)
	}
	if err := OpenJSON("server-secret-key", "wrong-purpose", tok, now, &out); err == nil {
		t.Fatal("expected wrong purpose AAD failure")
	}
	if err := OpenJSON("server-secret-key", "test-purpose", tok, now.Add(6*time.Minute), &out); err == nil {
		t.Fatal("expected expired token failure")
	}

	lim := NewLoginLimiter(3, 10*time.Minute)
	for i := 0; i < 3; i++ {
		if ok, _ := lim.Allow("1.2.3.4", now); !ok {
			t.Fatalf("expected attempt %d allowed", i)
		}
		lim.RecordFailure("1.2.3.4", now.Add(time.Duration(i)*time.Second))
	}
	if ok, wait := lim.Allow("1.2.3.4", now.Add(5*time.Second)); ok || wait <= 0 {
		t.Fatalf("expected 4th attempt blocked, got ok=%v wait=%v", ok, wait)
	}
	lim.Reset("1.2.3.4")
	if ok, _ := lim.Allow("1.2.3.4", now.Add(5*time.Second)); !ok {
		t.Fatal("expected reset to clear block")
	}
}

func TestOIDCClient_RS256_ES256_PKCE_UserInfo_AndAllowlist(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	var (
		srv          *httptest.Server
		activeAlg    = "RS256"
		lastVerifier string
		emitNonce    string
		emitGroups   = []string{"droplane-admins", "homelab"}
		emitEmail    = "admin@example.com"
	)

	signJWT := func(claims map[string]any, alg, kid string) string {
		hdrJSON, _ := json.Marshal(map[string]string{"alg": alg, "typ": "JWT", "kid": kid})
		payJSON, _ := json.Marshal(claims)
		input := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(payJSON)
		sum := sha256.Sum256([]byte(input))
		var sig []byte
		switch alg {
		case "RS256":
			sig, _ = rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, sum[:])
		case "ES256":
			r, s, _ := ecdsa.Sign(rand.Reader, ecKey, sum[:])
			sig = make([]byte, 64)
			rBytes, sBytes := r.Bytes(), s.Bytes()
			copy(sig[32-len(rBytes):32], rBytes)
			copy(sig[64-len(sBytes):64], sBytes)
		case "none":
			sig = nil
		}
		return input + "." + base64.RawURLEncoding.EncodeToString(sig)
	}

	now := time.Date(2026, 12, 18, 16, 0, 0, 0, time.UTC)

	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/application/o/droplane/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                 srv.URL + "/application/o/droplane/",
				"authorization_endpoint": srv.URL + "/application/o/authorize/",
				"token_endpoint":         srv.URL + "/application/o/token/",
				"userinfo_endpoint":      srv.URL + "/application/o/userinfo/",
				"jwks_uri":               srv.URL + "/application/o/droplane/jwks/",
			})
		case "/application/o/droplane/jwks/":
			eBuf := big.NewInt(int64(rsaKey.PublicKey.E)).Bytes()
			xPad := make([]byte, 32)
			yPad := make([]byte, 32)
			xb, yb := ecKey.PublicKey.X.Bytes(), ecKey.PublicKey.Y.Bytes()
			copy(xPad[32-len(xb):], xb)
			copy(yPad[32-len(yb):], yb)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{
					{
						"kty": "RSA", "use": "sig", "kid": "rsa-1", "alg": "RS256",
						"n": base64.RawURLEncoding.EncodeToString(rsaKey.PublicKey.N.Bytes()),
						"e": base64.RawURLEncoding.EncodeToString(eBuf),
					},
					{
						"kty": "EC", "use": "sig", "kid": "ec-1", "alg": "ES256", "crv": "P-256",
						"x": base64.RawURLEncoding.EncodeToString(xPad),
						"y": base64.RawURLEncoding.EncodeToString(yPad),
					},
				},
			})
		case "/application/o/token/":
			_ = r.ParseForm()
			lastVerifier = r.FormValue("code_verifier")
			kid := "rsa-1"
			if activeAlg == "ES256" {
				kid = "ec-1"
			}
			idTok := signJWT(map[string]any{
				"iss":                srv.URL + "/application/o/droplane/",
				"sub":                "ak-sub-001",
				"aud":                "droplane-client",
				"exp":                now.Add(10 * time.Minute).Unix(),
				"iat":                now.Unix(),
				"nonce":              emitNonce,
				"preferred_username": "akadmin",
				"email":              emitEmail,
				"email_verified":     true,
			}, activeAlg, kid)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "mock-access-token",
				"id_token":     idTok,
				"token_type":   "Bearer",
			})
		case "/application/o/userinfo/":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sub":    "ak-sub-001",
				"groups": emitGroups,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client, err := NewOIDCClient(OIDCConfig{
		Issuer:        srv.URL + "/application/o/droplane/",
		ClientID:      "droplane-client",
		ClientSecret:  "droplane-secret",
		RedirectURL:   "https://drop.example.com/admin/auth/oidc/callback",
		DisplayName:   "authentik",
		AllowedGroups: []string{"droplane-admins"},
		HTTPClient:    srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewOIDCClient failed: %v", err)
	}

	ctx := context.Background()
	emitNonce = "nonce-xyz-123"
	authURL, err := client.AuthCodeURL(ctx, "st-1", emitNonce, CodeChallengeS256("verifier-123"))
	if err != nil || !strings.Contains(authURL, "code_challenge_method=S256") || !strings.Contains(authURL, "state=st-1") {
		t.Fatalf("unexpected AuthCodeURL: %q err=%v", authURL, err)
	}

	// 1. RS256 happy path + UserInfo groups allowlist
	id, err := client.ExchangeAndVerify(ctx, "code-1", "verifier-123", emitNonce, now)
	if err != nil {
		t.Fatalf("RS256 ExchangeAndVerify failed: %v", err)
	}
	if lastVerifier != "verifier-123" || id.Username != "akadmin" || id.DisplayLabel() != "akadmin" || len(id.Groups) != 2 {
		t.Fatalf("unexpected identity: %+v verifier=%q", id, lastVerifier)
	}

	// 2. ES256 happy path
	activeAlg = "ES256"
	if _, err := client.ExchangeAndVerify(ctx, "code-2", "verifier-123", emitNonce, now); err != nil {
		t.Fatalf("ES256 ExchangeAndVerify failed: %v", err)
	}

	// 3. Wrong nonce must be rejected
	if _, err := client.ExchangeAndVerify(ctx, "code-3", "verifier-123", "different-nonce", now); err == nil {
		t.Fatal("expected nonce mismatch to fail")
	}

	// 4. alg=none must be rejected
	activeAlg = "none"
	if _, err := client.ExchangeAndVerify(ctx, "code-4", "verifier-123", emitNonce, now); err == nil {
		t.Fatal("expected alg=none to be rejected")
	}

	// 5. Unauthorized group must be rejected
	activeAlg = "RS256"
	emitGroups = []string{"guests"}
	if _, err := client.ExchangeAndVerify(ctx, "code-5", "verifier-123", emitNonce, now); err == nil {
		t.Fatal("expected unauthorized group to be rejected")
	}
}

func TestOIDC_StrictAuthorizationAndUserInfoSecurity(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	signJWT := func(claims map[string]any) string {
		hdrJSON, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": "rsa-1"})
		payJSON, _ := json.Marshal(claims)
		input := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(payJSON)
		sum := sha256.Sum256([]byte(input))
		sig, _ := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, sum[:])
		return input + "." + base64.RawURLEncoding.EncodeToString(sig)
	}

	var (
		srv          *httptest.Server
		idClaims     map[string]any
		uiResponse   map[string]any
		discOverride map[string]any
	)
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			if discOverride != nil {
				_ = json.NewEncoder(w).Encode(discOverride)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                 srv.URL,
				"authorization_endpoint": srv.URL + "/authorize",
				"token_endpoint":         srv.URL + "/token",
				"userinfo_endpoint":      srv.URL + "/userinfo",
				"jwks_uri":               srv.URL + "/jwks",
			})
		case "/jwks":
			eBuf := big.NewInt(int64(rsaKey.PublicKey.E)).Bytes()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{{
					"kty": "RSA", "use": "sig", "kid": "rsa-1", "alg": "RS256",
					"n": base64.RawURLEncoding.EncodeToString(rsaKey.PublicKey.N.Bytes()),
					"e": base64.RawURLEncoding.EncodeToString(eBuf),
				}},
			})
		case "/token":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "tok",
				"id_token":     signJWT(idClaims),
				"token_type":   "Bearer",
			})
		case "/userinfo":
			_ = json.NewEncoder(w).Encode(uiResponse)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	baseClaims := func() map[string]any {
		return map[string]any{
			"iss":                srv.URL,
			"sub":                "immutable-sub-42",
			"aud":                "client-1",
			"exp":                now.Add(10 * time.Minute).Unix(),
			"iat":                now.Unix(),
			"nonce":              "n-1",
			"preferred_username": "alice",
			"email":              "alice@example.com",
			"email_verified":     true,
		}
	}

	// 1. H-04: AllowedSubjects must match sub case-sensitively and NEVER match preferred_username.
	cSub, err := NewOIDCClient(OIDCConfig{
		Issuer:          srv.URL,
		ClientID:        "client-1",
		RedirectURL:     "https://drop.example.com/admin/auth/oidc/callback",
		AllowedSubjects: []string{"alice", "IMMUTABLE-SUB-42"},
		HTTPClient:      srv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	idClaims = baseClaims()
	uiResponse = map[string]any{"sub": "immutable-sub-42"}
	if _, err := cSub.ExchangeAndVerify(context.Background(), "code", "ver", "n-1", now); err == nil {
		t.Fatal("expected AllowedSubjects to reject preferred_username and case-mismatched sub")
	}

	cSubExact, err := NewOIDCClient(OIDCConfig{
		Issuer:          srv.URL,
		ClientID:        "client-1",
		RedirectURL:     "https://drop.example.com/admin/auth/oidc/callback",
		AllowedSubjects: []string{"immutable-sub-42"},
		HTTPClient:      srv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cSubExact.ExchangeAndVerify(context.Background(), "code", "ver", "n-1", now); err != nil {
		t.Fatalf("expected exact sub match to succeed: %v", err)
	}

	// 2. H-04: UserInfo missing sub, non-string sub, or mismatched sub must fail closed.
	for _, badUI := range []map[string]any{
		{"groups": []string{"admins"}},
		{"sub": 12345, "groups": []string{"admins"}},
		{"sub": "other-user", "groups": []string{"admins"}},
	} {
		uiResponse = badUI
		if _, err := cSubExact.ExchangeAndVerify(context.Background(), "code", "ver", "n-1", now); err == nil {
			t.Fatalf("expected UserInfo with bad sub %v to fail", badUI)
		}
	}

	// 3. H-04: AllowedEmails requires email_verified=true and must not mix email from UserInfo with email_verified from ID token.
	cEmail, err := NewOIDCClient(OIDCConfig{
		Issuer:        srv.URL,
		ClientID:      "client-1",
		RedirectURL:   "https://drop.example.com/admin/auth/oidc/callback",
		AllowedEmails: []string{"admin@example.com"},
		HTTPClient:    srv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	// Case A: ID token has unverified admin@example.com
	idClaims = baseClaims()
	idClaims["email"] = "admin@example.com"
	idClaims["email_verified"] = false
	uiResponse = map[string]any{"sub": "immutable-sub-42"}
	if _, err := cEmail.ExchangeAndVerify(context.Background(), "code", "ver", "n-1", now); err == nil {
		t.Fatal("expected unverified email to be rejected")
	}
	// Case B: ID token has verified attacker@example.com, UserInfo overrides email to admin@example.com WITHOUT email_verified=true
	idClaims = baseClaims()
	idClaims["email"] = "attacker@example.com"
	idClaims["email_verified"] = true
	uiResponse = map[string]any{"sub": "immutable-sub-42", "email": "admin@example.com"}
	if _, err := cEmail.ExchangeAndVerify(context.Background(), "code", "ver", "n-1", now); err == nil {
		t.Fatal("expected cross-response unverified email override to be rejected")
	}
	// Case C: ID token omits email, UserInfo provides both email and email_verified=true
	idClaims = baseClaims()
	delete(idClaims, "email")
	delete(idClaims, "email_verified")
	uiResponse = map[string]any{"sub": "immutable-sub-42", "email": "admin@example.com", "email_verified": true}
	if _, err := cEmail.ExchangeAndVerify(context.Background(), "code", "ver", "n-1", now); err != nil {
		t.Fatalf("expected verified email from UserInfo to succeed: %v", err)
	}

	// 4. M-06: Non-loopback HTTP issuer / redirect / discovered endpoint must be rejected.
	if _, err := NewOIDCClient(OIDCConfig{
		Issuer:        "http://idp.example.com/app",
		ClientID:      "client-1",
		RedirectURL:   "https://drop.example.com/callback",
		AllowedGroups: []string{"admins"},
	}); err == nil {
		t.Fatal("expected non-loopback HTTP issuer to be rejected")
	}
	if _, err := NewOIDCClient(OIDCConfig{
		Issuer:        "https://idp.example.com/app",
		ClientID:      "client-1",
		RedirectURL:   "http://drop.example.com/callback",
		AllowedGroups: []string{"admins"},
	}); err == nil {
		t.Fatal("expected non-loopback HTTP redirect URL to be rejected")
	}
	discOverride = map[string]any{
		"issuer":                 srv.URL,
		"authorization_endpoint": "http://remote-idp.example.com/authorize",
		"token_endpoint":         srv.URL + "/token",
		"jwks_uri":               srv.URL + "/jwks",
	}
	cBadDisc, err := NewOIDCClient(OIDCConfig{
		Issuer:          srv.URL,
		ClientID:        "client-1",
		RedirectURL:     "https://drop.example.com/callback",
		AllowedSubjects: []string{"immutable-sub-42"},
		HTTPClient:      srv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cBadDisc.AuthCodeURL(context.Background(), "st", "n", "ch"); err == nil {
		t.Fatal("expected non-loopback HTTP discovered authorization_endpoint to be rejected")
	}

	// 5. H-04: Exact issuer trailing-slash mismatch MUST be rejected (OIDC Discovery §4.3).
	discOverride = nil
	cSlashMismatch, err := NewOIDCClient(OIDCConfig{
		Issuer:          srv.URL + "/", // server returns srv.URL without trailing slash
		ClientID:        "client-1",
		RedirectURL:     "https://drop.example.com/callback",
		AllowedSubjects: []string{"immutable-sub-42"},
		HTTPClient:      srv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cSlashMismatch.AuthCodeURL(context.Background(), "st", "n", "ch"); err == nil {
		t.Fatal("expected trailing-slash issuer mismatch to be rejected")
	}

	// 6. H-04: Reverse cross-response claim mixing: ID token has email WITHOUT email_verified,
	// UserInfo has email_verified=true -> MUST NOT combine across responses.
	idClaims = baseClaims()
	idClaims["email"] = "admin@example.com"
	delete(idClaims, "email_verified")
	uiResponse = map[string]any{"sub": "immutable-sub-42", "email": "admin@example.com", "email_verified": true}
	if _, err := cEmail.ExchangeAndVerify(context.Background(), "code", "ver", "n-1", now); err == nil {
		t.Fatal("expected reverse cross-response email/email_verified mixing to be rejected")
	}

	// 7. M-06: Cross-origin redirect on OIDC token exchange MUST be refused; second origin must receive ZERO requests.
	var secondOriginHits int
	secondOrigin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secondOriginHits++
		w.WriteHeader(http.StatusOK)
	}))
	defer secondOrigin.Close()

	var redirIDP *httptest.Server
	redirIDP = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                 redirIDP.URL,
				"authorization_endpoint": redirIDP.URL + "/authorize",
				"token_endpoint":         redirIDP.URL + "/token",
				"jwks_uri":               redirIDP.URL + "/jwks",
			})
		case "/token":
			http.Redirect(w, r, secondOrigin.URL+"/steal-secret", http.StatusTemporaryRedirect)
		default:
			http.NotFound(w, r)
		}
	}))
	defer redirIDP.Close()

	cRedir, err := NewOIDCClient(OIDCConfig{
		Issuer:          redirIDP.URL,
		ClientID:        "client-1",
		ClientSecret:    "super-secret-oidc-client-secret",
		RedirectURL:     "https://drop.example.com/callback",
		AllowedSubjects: []string{"immutable-sub-42"},
		HTTPClient:      redirIDP.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cRedir.ExchangeAndVerify(context.Background(), "auth-code", "pkce-ver", "n-1", now); err == nil {
		t.Fatal("expected redirect on OIDC token exchange to be rejected")
	}
	if secondOriginHits != 0 {
		t.Fatalf("second origin received %d requests after redirect on OIDC token exchange!", secondOriginHits)
	}
}

func TestLoginLimiter_BoundedEvictionProtectsBlockedAccounts(t *testing.T) {
	// M-05: Flooding limiter past maxEntries with random IPs must NOT wipe blocked user: or 2fa-ch: keys.
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	lim := NewLoginLimiterWithMaxEntries(3, 15*time.Minute, 16)

	for i := 0; i < 3; i++ {
		lim.RecordFailure("user:admin", now.Add(time.Duration(i)*time.Second))
		lim.RecordFailure("2fa-ch:ch-123", now.Add(time.Duration(i)*time.Second))
	}
	if ok, _ := lim.Allow("user:admin", now.Add(5*time.Second)); ok {
		t.Fatal("expected user:admin blocked")
	}
	if ok, _ := lim.Allow("2fa-ch:ch-123", now.Add(5*time.Second)); ok {
		t.Fatal("expected 2fa-ch:ch-123 blocked")
	}

	// Spray 100 distinct IP keys (far exceeding maxEntries=16).
	for i := 0; i < 100; i++ {
		lim.RecordFailure("ip:198.51.100."+string(rune('0'+i%10))+"-"+string(rune('a'+i%26))+string(rune('A'+(i/26)%26)), now.Add(time.Duration(10+i)*time.Second))
	}

	// Both account and challenge lockouts MUST remain intact.
	if ok, _ := lim.Allow("user:admin", now.Add(2*time.Minute)); ok {
		t.Fatal("expected user:admin to stay blocked after IP flood")
	}
	if ok, _ := lim.Allow("2fa-ch:ch-123", now.Add(2*time.Minute)); ok {
		t.Fatal("expected 2fa-ch:ch-123 to stay blocked after IP flood")
	}
}

func TestSealAndOpenSecret_AtRestEncryption(t *testing.T) {
	// L-02: TOTP seed encryption at rest + legacy plaintext read compatibility.
	const key = "data-encryption-key-0123456789abcdef"
	const plain = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"

	sealed, err := SealSecret(key, "admin-totp-secret", plain)
	if err != nil {
		t.Fatalf("SealSecret failed: %v", err)
	}
	if !IsSealedSecret(sealed) || strings.Contains(sealed, plain) {
		t.Fatalf("expected encrypted secret with enc:v1: prefix and no plaintext, got %q", sealed)
	}
	got, err := OpenSecret(key, "admin-totp-secret", sealed)
	if err != nil || got != plain {
		t.Fatalf("OpenSecret failed: got=%q err=%v", got, err)
	}
	if _, err := OpenSecret("wrong-key-0123456789abcdef", "admin-totp-secret", sealed); err == nil {
		t.Fatal("expected OpenSecret with wrong key to fail")
	}
	// Legacy plaintext passes through transparently.
	legacy, err := OpenSecret(key, "admin-totp-secret", plain)
	if err != nil || legacy != plain {
		t.Fatalf("expected legacy plaintext passthrough, got=%q err=%v", legacy, err)
	}
}
