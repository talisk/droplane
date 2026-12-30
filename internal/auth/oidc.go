package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// OIDCConfig configures self-hosted OpenID Connect SSO (e.g. authentik, Authelia, Keycloak, Pocket ID).
type OIDCConfig struct {
	Issuer          string
	ClientID        string
	ClientSecret    string
	RedirectURL     string
	DisplayName     string
	Scopes          []string
	AllowedEmails   []string
	AllowedSubjects []string
	AllowedGroups   []string
	AutoRedirect    bool
	CAFile          string
	HTTPClient      *http.Client // optional override for tests
}

// Enabled reports whether OIDC authentication is configured.
func (c OIDCConfig) Enabled() bool {
	return strings.TrimSpace(c.Issuer) != "" && strings.TrimSpace(c.ClientID) != ""
}

// Label returns a display name for the SSO login button.
func (c OIDCConfig) Label() string {
	if s := strings.TrimSpace(c.DisplayName); s != "" {
		return s
	}
	return "OIDC SSO"
}

// EffectiveScopes returns configured scopes ensuring "openid" is always included.
func (c OIDCConfig) EffectiveScopes() []string {
	if len(c.Scopes) == 0 {
		return []string{"openid", "profile", "email", "groups"}
	}
	hasOpenID := false
	out := make([]string, 0, len(c.Scopes)+1)
	for _, s := range c.Scopes {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if s == "openid" {
			hasOpenID = true
		}
		out = append(out, s)
	}
	if !hasOpenID {
		out = append([]string{"openid"}, out...)
	}
	return out
}

// HasAllowlist reports whether explicit email/subject/group allowlists are active.
func (c OIDCConfig) HasAllowlist() bool {
	return len(c.AllowedEmails) > 0 || len(c.AllowedSubjects) > 0 || len(c.AllowedGroups) > 0
}

// OIDCIdentity holds verified identity claims from an OIDC login.
type OIDCIdentity struct {
	Issuer        string
	Subject       string
	Email         string
	EmailVerified *bool
	Username      string
	Name          string
	Groups        []string
}

// DisplayLabel returns the best human-readable label for sessions and headers.
func (id *OIDCIdentity) DisplayLabel() string {
	if id.Username != "" {
		return id.Username
	}
	if id.Email != "" {
		return id.Email
	}
	if id.Name != "" {
		return id.Name
	}
	return id.Subject
}

// OIDCClient performs Discovery, PKCE S256 auth code exchange, JWKS signature verification,
// UserInfo enrichment, and allowlist authorization using only Go standard library packages.
type OIDCClient struct {
	cfg        OIDCConfig
	httpClient *http.Client

	mu            sync.Mutex
	discovery     *oidcDiscoveryDoc
	discoveryAt   time.Time
	jwks          []jwkKey
	jwksAt        time.Time
	lastForceJWKS time.Time
}

type oidcDiscoveryDoc struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserInfoEndpoint      string `json:"userinfo_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

type jwksResponse struct {
	Keys []jwkKey `json:"keys"`
}

type jwkKey struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// IsLoopbackHost reports whether host (hostname or IP literal without port) is a loopback address.
func IsLoopbackHost(host string) bool {
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	if h == "localhost" {
		return true
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		return ip.IsLoopback()
	}
	return false
}

// ValidateOIDCEndpointURL verifies that an OIDC issuer or discovered endpoint URL is valid
// and enforces HTTPS for all non-loopback hosts (and whenever requireHTTPS is true).
func ValidateOIDCEndpointURL(raw string, requireHTTPS bool) error {
	trimmed := strings.TrimSpace(raw)
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" || u.User != nil {
		return fmt.Errorf("invalid URL %q", raw)
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
		return nil
	case "http":
		if requireHTTPS || !IsLoopbackHost(u.Hostname()) {
			return fmt.Errorf("URL must use https for non-loopback host: %q", u.Host)
		}
		return nil
	default:
		return fmt.Errorf("unsupported URL scheme %q", u.Scheme)
	}
}

func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	if !strings.EqualFold(a.Scheme, b.Scheme) {
		return false
	}
	hostA, hostB := strings.ToLower(a.Hostname()), strings.ToLower(b.Hostname())
	if hostA != hostB {
		return false
	}
	portA, portB := a.Port(), b.Port()
	if portA == "" {
		if strings.EqualFold(a.Scheme, "https") {
			portA = "443"
		} else {
			portA = "80"
		}
	}
	if portB == "" {
		if strings.EqualFold(b.Scheme, "https") {
			portB = "443"
		} else {
			portB = "80"
		}
	}
	return portA == portB
}

// NewOIDCClient validates config and constructs an OIDC client.
func NewOIDCClient(cfg OIDCConfig) (*OIDCClient, error) {
	if !cfg.Enabled() {
		return nil, fmt.Errorf("oidc issuer and client_id are required")
	}
	if err := ValidateOIDCEndpointURL(cfg.Issuer, false); err != nil {
		return nil, fmt.Errorf("invalid DROPLANE_OIDC_ISSUER: %w", err)
	}
	if strings.TrimSpace(cfg.RedirectURL) != "" {
		if err := ValidateOIDCEndpointURL(cfg.RedirectURL, false); err != nil {
			return nil, fmt.Errorf("invalid DROPLANE_OIDC_REDIRECT_URL: %w", err)
		}
	}
	hc := cfg.HTTPClient
	if hc == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		if caPath := strings.TrimSpace(cfg.CAFile); caPath != "" {
			pemBytes, err := os.ReadFile(caPath)
			if err != nil {
				return nil, fmt.Errorf("read DROPLANE_OIDC_CA_FILE: %w", err)
			}
			pool, err := x509.SystemCertPool()
			if err != nil || pool == nil {
				pool = x509.NewCertPool()
			}
			if !pool.AppendCertsFromPEM(pemBytes) {
				return nil, fmt.Errorf("invalid PEM certificates in DROPLANE_OIDC_CA_FILE")
			}
			if tr.TLSClientConfig == nil {
				tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
			}
			tr.TLSClientConfig.RootCAs = pool
		}
		hc = &http.Client{
			Timeout:   15 * time.Second,
			Transport: tr,
		}
	}
	// Always wrap HTTPClient with a strict redirect policy:
	// - Never follow redirects on non-GET requests (token exchange carries client_secret/code/verifier in body).
	// - Never follow redirects when Authorization header is present (UserInfo bearer token).
	// - Never allow HTTPS->HTTP downgrades or cross-origin redirects even on discovery/JWKS GETs.
	wrappedHC := *hc
	wrappedHC.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 {
			return fmt.Errorf("too many oidc redirects")
		}
		prev := via[len(via)-1]
		if prev.Method != http.MethodGet || req.Method != http.MethodGet {
			return fmt.Errorf("refusing redirect on non-GET oidc request")
		}
		if prev.Header.Get("Authorization") != "" || req.Header.Get("Authorization") != "" {
			return fmt.Errorf("refusing redirect on authenticated oidc request")
		}
		if strings.EqualFold(prev.URL.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
			return fmt.Errorf("refusing https to http redirect")
		}
		if err := ValidateOIDCEndpointURL(req.URL.String(), false); err != nil {
			return fmt.Errorf("refusing redirect to unsafe endpoint: %w", err)
		}
		if !sameOrigin(prev.URL, req.URL) {
			return fmt.Errorf("refusing cross-origin oidc redirect")
		}
		return nil
	}
	return &OIDCClient{
		cfg:        cfg,
		httpClient: &wrappedHC,
	}, nil
}

// Config returns the client's immutable configuration.
func (c *OIDCClient) Config() OIDCConfig {
	return c.cfg
}

// CodeChallengeS256 derives an RFC 7636 S256 PKCE code challenge from verifier.
func CodeChallengeS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// AuthCodeURL discovers the provider's authorization endpoint and builds the login URL.
func (c *OIDCClient) AuthCodeURL(ctx context.Context, state, nonce, codeChallenge string) (string, error) {
	doc, err := c.getDiscovery(ctx)
	if err != nil {
		return "", err
	}
	u, err := url.Parse(doc.AuthorizationEndpoint)
	if err != nil {
		return "", fmt.Errorf("invalid authorization_endpoint: %w", err)
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", c.cfg.ClientID)
	q.Set("redirect_uri", c.cfg.RedirectURL)
	q.Set("scope", strings.Join(c.cfg.EffectiveScopes(), " "))
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", codeChallenge)
	q.Set("code_challenge_method", "S256")
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// ExchangeAndVerify exchanges an authorization code using PKCE, cryptographically verifies
// the ID Token JWT via JWKS, optionally enriches claims from UserInfo, and enforces allowlists.
func (c *OIDCClient) ExchangeAndVerify(ctx context.Context, code, codeVerifier, expectedNonce string, now time.Time) (*OIDCIdentity, error) {
	if strings.TrimSpace(code) == "" {
		return nil, fmt.Errorf("missing authorization code")
	}
	doc, err := c.getDiscovery(ctx)
	if err != nil {
		return nil, err
	}

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", c.cfg.RedirectURL)
	form.Set("client_id", c.cfg.ClientID)
	if c.cfg.ClientSecret != "" {
		form.Set("client_secret", c.cfg.ClientSecret)
	}
	if codeVerifier != "" {
		form.Set("code_verifier", codeVerifier)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, doc.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("oidc token exchange failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read token response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("oidc token endpoint returned HTTP %d", resp.StatusCode)
	}

	var tokResp struct {
		AccessToken string `json:"access_token"`
		IDToken     string `json:"id_token"`
		TokenType   string `json:"token_type"`
	}
	if err := json.Unmarshal(body, &tokResp); err != nil {
		return nil, fmt.Errorf("decode token response: %w", err)
	}
	if strings.TrimSpace(tokResp.IDToken) == "" {
		return nil, fmt.Errorf("oidc provider did not return id_token")
	}

	id, err := c.verifyIDToken(ctx, doc, tokResp.IDToken, expectedNonce, now)
	if err != nil {
		return nil, err
	}

	// UserInfo enrichment for providers (including authentik) that place
	// groups/email/preferred_username in UserInfo rather than solely in id_token.
	// Per OIDC Core §5.3.2, a UserInfo response with a missing or mismatched sub MUST be rejected.
	if doc.UserInfoEndpoint != "" && tokResp.AccessToken != "" {
		if err := c.enrichFromUserInfo(ctx, doc.UserInfoEndpoint, tokResp.AccessToken, id); err != nil {
			return nil, err
		}
	}

	if err := c.Authorize(id); err != nil {
		return nil, err
	}
	return id, nil
}

// Authorize checks an already-verified OIDCIdentity against configured allowlists.
// Per OIDC Core §5.7, subject matching binds strictly to exact (iss, sub) without
// matching mutable preferred_username, and email matching requires explicit email_verified=true.
func (c *OIDCClient) Authorize(id *OIDCIdentity) error {
	if id == nil || strings.TrimSpace(id.Subject) == "" {
		return fmt.Errorf("missing oidc subject")
	}
	wantIss := strings.TrimSpace(c.cfg.Issuer)
	gotIss := strings.TrimSpace(id.Issuer)
	if gotIss == "" || subtle.ConstantTimeCompare([]byte(gotIss), []byte(wantIss)) != 1 {
		return fmt.Errorf("oidc issuer mismatch")
	}
	if !c.cfg.HasAllowlist() {
		return nil
	}

	// 1. Exact case-sensitive subject allowlist (bound to verified issuer above).
	for _, allowed := range c.cfg.AllowedSubjects {
		a := strings.TrimSpace(allowed)
		if a == "" {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(id.Subject), []byte(a)) == 1 {
			return nil
		}
	}

	// 2. Email allowlist (requires explicit email_verified=true paired with the same email).
	if id.Email != "" && id.EmailVerified != nil && *id.EmailVerified {
		for _, allowed := range c.cfg.AllowedEmails {
			if a := strings.TrimSpace(allowed); a != "" && strings.EqualFold(id.Email, a) {
				return nil
			}
		}
	}

	// 3. Groups allowlist (e.g. authentik groups claim) using exact match.
	for _, allowed := range c.cfg.AllowedGroups {
		a := strings.TrimSpace(allowed)
		if a == "" {
			continue
		}
		for _, g := range id.Groups {
			if g == a {
				return nil
			}
		}
	}

	return errors.New("account is not authorized to access Droplane admin console")
}

func (c *OIDCClient) getDiscovery(ctx context.Context) (*oidcDiscoveryDoc, error) {
	c.mu.Lock()
	if c.discovery != nil && time.Since(c.discoveryAt) < time.Hour {
		doc := *c.discovery
		c.mu.Unlock()
		return &doc, nil
	}
	c.mu.Unlock()

	wellKnown := strings.TrimRight(strings.TrimSpace(c.cfg.Issuer), "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, wellKnown, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("oidc discovery failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("oidc discovery returned HTTP %d", resp.StatusCode)
	}
	var doc oidcDiscoveryDoc
	if err := json.NewDecoder(io.LimitReader(resp.Body, 512<<10)).Decode(&doc); err != nil {
		return nil, fmt.Errorf("decode oidc discovery: %w", err)
	}
	if doc.Issuer == "" || doc.AuthorizationEndpoint == "" || doc.TokenEndpoint == "" || doc.JWKSURI == "" {
		return nil, fmt.Errorf("incomplete oidc discovery document")
	}
	// Per OIDC Discovery 1.0 §4.3, the returned issuer MUST match the configured issuer string identically.
	if subtle.ConstantTimeCompare([]byte(doc.Issuer), []byte(strings.TrimSpace(c.cfg.Issuer))) != 1 {
		return nil, fmt.Errorf("oidc discovery issuer mismatch")
	}
	issuerHTTPS := strings.HasPrefix(strings.ToLower(strings.TrimSpace(c.cfg.Issuer)), "https://")
	if err := ValidateOIDCEndpointURL(doc.AuthorizationEndpoint, issuerHTTPS); err != nil {
		return nil, fmt.Errorf("invalid authorization_endpoint: %w", err)
	}
	if err := ValidateOIDCEndpointURL(doc.TokenEndpoint, issuerHTTPS); err != nil {
		return nil, fmt.Errorf("invalid token_endpoint: %w", err)
	}
	if err := ValidateOIDCEndpointURL(doc.JWKSURI, issuerHTTPS); err != nil {
		return nil, fmt.Errorf("invalid jwks_uri: %w", err)
	}
	if strings.TrimSpace(doc.UserInfoEndpoint) != "" {
		if err := ValidateOIDCEndpointURL(doc.UserInfoEndpoint, issuerHTTPS); err != nil {
			return nil, fmt.Errorf("invalid userinfo_endpoint: %w", err)
		}
	}

	c.mu.Lock()
	c.discovery = &doc
	c.discoveryAt = time.Now()
	c.mu.Unlock()
	return &doc, nil
}

func (c *OIDCClient) getJWKS(ctx context.Context, jwksURI string, force bool) ([]jwkKey, error) {
	c.mu.Lock()
	if !force && len(c.jwks) > 0 && time.Since(c.jwksAt) < time.Hour {
		keys := append([]jwkKey(nil), c.jwks...)
		c.mu.Unlock()
		return keys, nil
	}
	if force && len(c.jwks) > 0 && time.Since(c.lastForceJWKS) < 10*time.Second {
		keys := append([]jwkKey(nil), c.jwks...)
		c.mu.Unlock()
		return keys, nil
	}
	c.mu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch jwks: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks endpoint returned HTTP %d", resp.StatusCode)
	}
	var body jwksResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body); err != nil {
		return nil, fmt.Errorf("decode jwks: %w", err)
	}
	if len(body.Keys) == 0 {
		return nil, fmt.Errorf("jwks contains no keys")
	}

	c.mu.Lock()
	c.jwks = body.Keys
	c.jwksAt = time.Now()
	if force {
		c.lastForceJWKS = time.Now()
	}
	keys := append([]jwkKey(nil), c.jwks...)
	c.mu.Unlock()
	return keys, nil
}

func (c *OIDCClient) verifyIDToken(ctx context.Context, doc *oidcDiscoveryDoc, rawJWT, expectedNonce string, now time.Time) (*OIDCIdentity, error) {
	parts := strings.Split(rawJWT, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("malformed id_token jwt")
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("decode jwt header: %w", err)
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("decode jwt payload: %w", err)
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("decode jwt signature: %w", err)
	}

	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return nil, fmt.Errorf("parse jwt header: %w", err)
	}
	if !isAllowedJWSAlg(hdr.Alg) {
		return nil, fmt.Errorf("unsupported jwt alg %q", hdr.Alg)
	}

	signingInput := []byte(parts[0] + "." + parts[1])
	keys, err := c.getJWKS(ctx, doc.JWKSURI, false)
	if err != nil {
		return nil, err
	}
	if err := verifyJWTSignature(keys, hdr.Alg, hdr.Kid, signingInput, sigBytes); err != nil {
		// Retry once after refreshing JWKS in case of key rotation.
		refreshed, rErr := c.getJWKS(ctx, doc.JWKSURI, true)
		if rErr != nil {
			return nil, err
		}
		if err2 := verifyJWTSignature(refreshed, hdr.Alg, hdr.Kid, signingInput, sigBytes); err2 != nil {
			return nil, err2
		}
	}

	var rawClaims map[string]any
	if err := json.Unmarshal(payloadBytes, &rawClaims); err != nil {
		return nil, fmt.Errorf("parse jwt claims: %w", err)
	}

	iss, _ := rawClaims["iss"].(string)
	if subtle.ConstantTimeCompare([]byte(iss), []byte(doc.Issuer)) != 1 {
		return nil, fmt.Errorf("id_token issuer mismatch")
	}
	sub, _ := rawClaims["sub"].(string)
	if strings.TrimSpace(sub) == "" {
		return nil, fmt.Errorf("id_token missing sub")
	}
	if !claimAudienceContains(rawClaims["aud"], c.cfg.ClientID) {
		return nil, fmt.Errorf("id_token audience mismatch")
	}
	// If aud is an array with >1 audience and azp is set, azp must equal client_id.
	if audArr, ok := rawClaims["aud"].([]any); ok && len(audArr) > 1 {
		if azp, ok := rawClaims["azp"].(string); ok && azp != "" && azp != c.cfg.ClientID {
			return nil, fmt.Errorf("id_token azp mismatch")
		}
	}

	expFloat, ok := rawClaims["exp"].(float64)
	if !ok || expFloat <= 0 {
		return nil, fmt.Errorf("id_token missing exp")
	}
	nowUnix := now.UTC().Unix()
	if nowUnix > int64(expFloat)+60 {
		return nil, fmt.Errorf("id_token expired")
	}
	if nbfFloat, ok := rawClaims["nbf"].(float64); ok && nowUnix+120 < int64(nbfFloat) {
		return nil, fmt.Errorf("id_token not yet valid")
	}
	if expectedNonce != "" {
		nonce, _ := rawClaims["nonce"].(string)
		if subtle.ConstantTimeCompare([]byte(nonce), []byte(expectedNonce)) != 1 {
			return nil, fmt.Errorf("id_token nonce mismatch")
		}
	}

	id := &OIDCIdentity{
		Issuer:  iss,
		Subject: sub,
	}
	mergeOIDCClaims(id, rawClaims, true)
	return id, nil
}

func (c *OIDCClient) enrichFromUserInfo(ctx context.Context, endpoint, accessToken string, id *OIDCIdentity) error {
	uCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(uCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	var claims map[string]any
	if err := json.NewDecoder(io.LimitReader(resp.Body, 512<<10)).Decode(&claims); err != nil {
		return nil
	}
	// Per OIDC Core §5.3.2, UserInfo MUST include a string "sub" that matches the ID Token "sub" exactly.
	sub, ok := claims["sub"].(string)
	if !ok || strings.TrimSpace(sub) == "" || subtle.ConstantTimeCompare([]byte(sub), []byte(id.Subject)) != 1 {
		return fmt.Errorf("oidc userinfo sub missing or does not match id_token sub")
	}
	mergeOIDCClaims(id, claims, false)
	return nil
}

func mergeOIDCClaims(id *OIDCIdentity, claims map[string]any, fromIDToken bool) {
	// Keep email and email_verified strictly paired within the same single response.
	// Never attach email_verified from UserInfo onto an email claim that came from ID Token (or vice versa).
	emailVal, _ := claims["email"].(string)
	emailVal = strings.TrimSpace(emailVal)
	evVal, hasEV := claims["email_verified"].(bool)
	if fromIDToken {
		if emailVal != "" {
			id.Email = emailVal
			if hasEV {
				b := evVal
				id.EmailVerified = &b
			}
		}
	} else if emailVal != "" && id.Email == "" {
		id.Email = emailVal
		if hasEV {
			b := evVal
			id.EmailVerified = &b
		}
	}

	if id.Username == "" {
		if v, ok := claims["preferred_username"].(string); ok {
			id.Username = strings.TrimSpace(v)
		}
	}
	if id.Name == "" {
		if v, ok := claims["name"].(string); ok {
			id.Name = strings.TrimSpace(v)
		}
	}
	if groups := extractStringSlice(claims["groups"]); len(groups) > 0 {
		seen := make(map[string]struct{}, len(id.Groups))
		for _, g := range id.Groups {
			seen[g] = struct{}{}
		}
		for _, g := range groups {
			if _, ok := seen[g]; !ok {
				seen[g] = struct{}{}
				id.Groups = append(id.Groups, g)
			}
		}
	}
}

func extractStringSlice(v any) []string {
	switch val := v.(type) {
	case []any:
		out := make([]string, 0, len(val))
		for _, item := range val {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	case string:
		if val != "" {
			return []string{val}
		}
	}
	return nil
}

func claimAudienceContains(aud any, clientID string) bool {
	switch v := aud.(type) {
	case string:
		return subtle.ConstantTimeCompare([]byte(v), []byte(clientID)) == 1
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && subtle.ConstantTimeCompare([]byte(s), []byte(clientID)) == 1 {
				return true
			}
		}
	}
	return false
}

func isAllowedJWSAlg(alg string) bool {
	switch alg {
	case "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512":
		return true
	default:
		return false
	}
}

func verifyJWTSignature(keys []jwkKey, alg, kid string, signingInput, sig []byte) error {
	var candidates []jwkKey
	for _, k := range keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		if kid != "" && k.Kid != "" && k.Kid != kid {
			continue
		}
		if k.Alg != "" && k.Alg != alg {
			continue
		}
		candidates = append(candidates, k)
	}
	if len(candidates) == 0 {
		return fmt.Errorf("no matching jwk for kid=%q alg=%q", kid, alg)
	}

	var lastErr error
	for _, k := range candidates {
		if err := verifySingleJWK(k, alg, signingInput, sig); err == nil {
			return nil
		} else {
			lastErr = err
		}
	}
	if lastErr != nil {
		return lastErr
	}
	return fmt.Errorf("jwt signature verification failed")
}

func verifySingleJWK(k jwkKey, alg string, signingInput, sig []byte) error {
	switch alg {
	case "RS256", "RS384", "RS512", "PS256", "PS384", "PS512":
		if k.Kty != "RSA" {
			return fmt.Errorf("jwk kty %q does not match %s", k.Kty, alg)
		}
		pub, err := parseRSAPublicJWK(k)
		if err != nil {
			return err
		}
		hashAlg := jwsHash(alg)
		h := hashAlg.New()
		h.Write(signingInput)
		digest := h.Sum(nil)
		if strings.HasPrefix(alg, "PS") {
			return rsa.VerifyPSS(pub, hashAlg, digest, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		}
		return rsa.VerifyPKCS1v15(pub, hashAlg, digest, sig)

	case "ES256", "ES384", "ES512":
		if k.Kty != "EC" {
			return fmt.Errorf("jwk kty %q does not match %s", k.Kty, alg)
		}
		pub, keySize, err := parseECPublicJWK(k, alg)
		if err != nil {
			return err
		}
		if len(sig) != 2*keySize {
			return fmt.Errorf("invalid ecdsa signature length")
		}
		hashAlg := jwsHash(alg)
		h := hashAlg.New()
		h.Write(signingInput)
		digest := h.Sum(nil)
		r := new(big.Int).SetBytes(sig[:keySize])
		s := new(big.Int).SetBytes(sig[keySize:])
		if !ecdsa.Verify(pub, digest, r, s) {
			return fmt.Errorf("invalid ecdsa signature")
		}
		return nil
	default:
		return fmt.Errorf("unsupported alg %q", alg)
	}
}

func jwsHash(alg string) crypto.Hash {
	switch alg {
	case "RS256", "PS256", "ES256":
		return crypto.SHA256
	case "RS384", "PS384", "ES384":
		return crypto.SHA384
	case "RS512", "PS512", "ES512":
		return crypto.SHA512
	default:
		return crypto.SHA256
	}
}

func parseRSAPublicJWK(k jwkKey) (*rsa.PublicKey, error) {
	nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
	if err != nil || len(nBytes) == 0 {
		return nil, fmt.Errorf("invalid rsa n")
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
	if err != nil || len(eBytes) == 0 || len(eBytes) > 8 {
		return nil, fmt.Errorf("invalid rsa e")
	}
	var eInt int
	for _, b := range eBytes {
		eInt = (eInt << 8) | int(b)
	}
	if eInt < 3 {
		return nil, fmt.Errorf("invalid rsa exponent")
	}
	return &rsa.PublicKey{
		N: new(big.Int).SetBytes(nBytes),
		E: eInt,
	}, nil
}

func parseECPublicJWK(k jwkKey, alg string) (*ecdsa.PublicKey, int, error) {
	var (
		curve   elliptic.Curve
		keySize int
	)
	switch {
	case alg == "ES256" && (k.Crv == "" || k.Crv == "P-256"):
		curve, keySize = elliptic.P256(), 32
	case alg == "ES384" && (k.Crv == "" || k.Crv == "P-384"):
		curve, keySize = elliptic.P384(), 48
	case alg == "ES512" && (k.Crv == "" || k.Crv == "P-521"):
		curve, keySize = elliptic.P521(), 66
	default:
		return nil, 0, fmt.Errorf("curve %q does not match %s", k.Crv, alg)
	}
	xBytes, err := base64.RawURLEncoding.DecodeString(k.X)
	if err != nil || len(xBytes) != keySize {
		return nil, 0, fmt.Errorf("invalid ec x")
	}
	yBytes, err := base64.RawURLEncoding.DecodeString(k.Y)
	if err != nil || len(yBytes) != keySize {
		return nil, 0, fmt.Errorf("invalid ec y")
	}
	point := make([]byte, 1+2*keySize)
	point[0] = 4 // SEC 1 uncompressed, with fixed-width JWK coordinates.
	copy(point[1:], xBytes)
	copy(point[1+keySize:], yBytes)
	key, err := ecdsa.ParseUncompressedPublicKey(curve, point)
	if err != nil {
		return nil, 0, fmt.Errorf("invalid EC public key: %w", err)
	}
	return key, keySize, nil
}
