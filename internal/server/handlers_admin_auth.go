package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/talisk/droplane/internal/artifact"
	"github.com/talisk/droplane/internal/auth"
	"github.com/talisk/droplane/internal/store"
)

const (
	cookieAdminSession   = "__Host-droplane_admin"
	cookie2FAChallenge   = "__Host-droplane_2fa"
	cookie2FASetup       = "__Host-droplane_2fa_setup"
	cookieOIDCState      = "__Host-droplane_oidc_state"
	cookieRecoveryFlash  = "__Host-droplane_rc_flash"
	totpSecretPurpose    = "admin-totp-secret"
	max2FAChallengeTries = 5
)

type pending2FAChallenge struct {
	ChallengeID       string `json:"cid"`
	Username          string `json:"u"`
	CredentialVersion int64  `json:"cv"`
}

type pending2FASetup struct {
	Username          string `json:"u"`
	Secret            string `json:"s"`
	SessionHash       string `json:"sh"`
	CredentialVersion int64  `json:"cv"`
}

type oidcStateCookie struct {
	State        string `json:"st"`
	Nonce        string `json:"nc"`
	CodeVerifier string `json:"cv"`
}

type recoveryFlashPayload struct {
	Codes []string `json:"c"`
}

func (s *Server) isHTTPS() bool {
	return strings.HasPrefix(strings.ToLower(s.cfg.BaseURL), "https://")
}

func (s *Server) isOIDCOnly() bool {
	return s.cfg.AdminOIDCOnly && s.oidc != nil
}

func (s *Server) totpEncryptionKey() string {
	return firstNonEmpty(s.cfg.DataEncryptionKey, s.cfg.AdminToken)
}

func (s *Server) sealTOTPSecret(plain string) (string, error) {
	return auth.SealSecret(s.totpEncryptionKey(), totpSecretPurpose, plain)
}

func (s *Server) openTOTPSecret(stored string) (string, error) {
	return auth.OpenSecret(s.totpEncryptionKey(), totpSecretPurpose, stored)
}

func (s *Server) migratePlaintextTOTPSecret(ctx context.Context) error {
	acc, err := s.store.GetAdminAccount(ctx)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if !acc.TOTPEnabled || acc.TOTPSecret == "" {
		return nil
	}
	if !auth.IsSealedSecret(acc.TOTPSecret) {
		sealed, sealErr := s.sealTOTPSecret(acc.TOTPSecret)
		if sealErr != nil {
			return fmt.Errorf("seal legacy totp secret: %w", sealErr)
		}
		if err := s.store.MigrateAdminTOTPSecret(ctx, sealed, s.now()); err != nil {
			return fmt.Errorf("migrate legacy totp secret: %w", err)
		}
		return nil
	}
	// Verify existing ciphertext is decryptable with the active key; if an operator newly added
	// DROPLANE_DATA_ENCRYPTION_KEY on an existing DB encrypted under AdminToken, migrate seamlessly.
	if _, openErr := s.openTOTPSecret(acc.TOTPSecret); openErr != nil {
		if s.cfg.DataEncryptionKey != "" {
			if plain, legacyErr := auth.OpenSecret(s.cfg.AdminToken, totpSecretPurpose, acc.TOTPSecret); legacyErr == nil {
				reSealed, sealErr := s.sealTOTPSecret(plain)
				if sealErr != nil {
					return fmt.Errorf("re-seal totp secret under data encryption key: %w", sealErr)
				}
				if err := s.store.MigrateAdminTOTPSecret(ctx, reSealed, s.now()); err != nil {
					return fmt.Errorf("persist migrated totp secret: %w", err)
				}
				return nil
			}
		}
		log.Printf("droplane warning: stored TOTP secret cannot be decrypted with current key; recovery codes remain usable and offline `droplane admin reset-2fa` is available")
	}
	return nil
}

func (s *Server) trustProxyHeaders() bool {
	if s.cfg.TrustProxyHeaders != nil {
		return *s.cfg.TrustProxyHeaders
	}
	if len(s.cfg.TrustedProxyCIDRs) > 0 {
		return true
	}
	host, _, err := net.SplitHostPort(s.cfg.ListenAddr)
	if err != nil {
		host = s.cfg.ListenAddr
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

func (s *Server) isTrustedProxyIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	for _, p := range s.trustedProxies {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func parseCanonicalIP(raw string) (netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Addr{}, false
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	s = strings.Trim(s, "[]")
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func (s *Server) clientIP(r *http.Request) string {
	peerIP, peerValid := parseCanonicalIP(r.RemoteAddr)
	if s.trustProxyHeaders() && peerValid && s.isTrustedProxyIP(peerIP) {
		// Combine all X-Forwarded-For header lines in arrival order and walk right-to-left,
		// stripping trusted proxy hops. Stop immediately if any malformed entry is encountered
		// so attacker-injected malformed tokens cannot skip over proxy hops.
		var chain []string
		for _, hdr := range r.Header.Values("X-Forwarded-For") {
			chain = append(chain, strings.Split(hdr, ",")...)
		}
		if len(chain) > 0 {
			var fallback netip.Addr
			for i := len(chain) - 1; i >= 0; i-- {
				ip, ok := parseCanonicalIP(chain[i])
				if !ok {
					// Malformed hop breaks trust in anything further left.
					break
				}
				if !fallback.IsValid() {
					fallback = ip
				}
				if !s.isTrustedProxyIP(ip) {
					return ip.String()
				}
			}
			if fallback.IsValid() {
				return fallback.String()
			}
			// An explicit X-Forwarded-For header was present but its rightmost entry was invalid:
			// fall back directly to peerIP rather than consulting X-Real-IP.
			return peerIP.String()
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			if ip, ok := parseCanonicalIP(xri); ok {
				return ip.String()
			}
		}
	}
	if peerValid {
		return peerIP.String()
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}

func capRateKey(prefix, val string) string {
	v := strings.ToLower(strings.TrimSpace(val))
	if len(v) > 128 {
		v = v[:128]
	}
	return prefix + v
}

func (s *Server) bootstrapAdminAccount(ctx context.Context) error {
	if s.cfg.AdminUsername == "" || (s.cfg.AdminPasswordHash == "" && s.cfg.AdminPassword == "") {
		return nil
	}
	if _, err := s.store.GetAdminAccount(ctx); err == nil {
		return nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	username, err := auth.NormalizeUsername(s.cfg.AdminUsername)
	if err != nil {
		return err
	}
	pwHash := s.cfg.AdminPasswordHash
	if pwHash == "" {
		pwHash, err = auth.HashPassword(s.cfg.AdminPassword)
		if err != nil {
			return fmt.Errorf("hash bootstrap admin password: %w", err)
		}
	}
	return s.store.UpsertAdminAccount(ctx, username, pwHash, s.now())
}

func (s *Server) tokenLoginPolicyHash() string {
	return auth.HashOpaqueToken("droplane-token-login-v1:" + s.cfg.AdminToken)
}

func (s *Server) isTokenLoginAllowed(ctx context.Context) (allowed bool, envForced bool) {
	if s.isOIDCOnly() {
		return false, true
	}
	if s.cfg.AdminAllowTokenLogin != nil {
		return *s.cfg.AdminAllowTokenLogin, true
	}
	val, found, err := s.store.GetAdminSetting(ctx, store.AllowTokenLoginSetting)
	if err != nil {
		// Fail closed if policy storage cannot be read.
		return false, false
	}
	if !found {
		return true, false
	}
	return val == "1" || strings.EqualFold(val, "true"), false
}

func (s *Server) currentAdminSession(r *http.Request) (*store.AdminSession, bool) {
	c, err := r.Cookie(s.adminCookieName(cookieAdminSession))
	if err != nil || strings.TrimSpace(c.Value) == "" {
		return nil, false
	}
	tokenHash := auth.HashOpaqueToken(c.Value)
	now := s.now()
	sess, err := s.store.GetAdminSession(r.Context(), tokenHash, now)
	if err != nil {
		return nil, false
	}
	if s.isOIDCOnly() && sess.AuthMethod != "oidc" {
		_ = s.store.DeleteAdminSession(r.Context(), tokenHash)
		return nil, false
	}
	if sess.AuthMethod == "oidc" {
		wantPolicy := s.oidcPolicyHash()
		if wantPolicy == "" || subtle.ConstantTimeCompare([]byte(sess.PolicyHash), []byte(wantPolicy)) != 1 {
			_ = s.store.DeleteAdminSession(r.Context(), tokenHash)
			return nil, false
		}
	}
	// Defense-in-depth: password-based sessions must match the current local account credential version.
	if strings.HasPrefix(sess.AuthMethod, "password") {
		acc, accErr := s.store.GetAdminAccount(r.Context())
		if accErr != nil || sess.CredentialVersion != acc.CredentialVersion {
			return nil, false
		}
	}
	// Refresh last_seen_at at most every 5 minutes to avoid SQLite write amplification.
	if now.Sub(sess.LastSeenAt) >= 5*time.Minute {
		_ = s.store.TouchAdminSession(r.Context(), tokenHash, now)
		sess.LastSeenAt = now
	}
	return sess, true
}

func (s *Server) buildAdminSession(r *http.Request, subject, displayName, authMethod string, credVersion int64) (rawToken string, sess *store.AdminSession, err error) {
	rawToken, err = auth.RandomTokenBase64URL(32)
	if err != nil {
		return "", nil, err
	}
	csrfToken, err := auth.RandomTokenBase64URL(24)
	if err != nil {
		return "", nil, err
	}
	now := s.now()
	ua := strings.TrimSpace(r.UserAgent())
	if len(ua) > 200 {
		ua = ua[:200]
	}
	policyHash := ""
	if authMethod == "oidc" {
		policyHash = s.oidcPolicyHash()
	} else if authMethod == "token" {
		policyHash = s.tokenLoginPolicyHash()
	}
	sess = &store.AdminSession{
		TokenHash:         auth.HashOpaqueToken(rawToken),
		CSRFToken:         csrfToken,
		Subject:           subject,
		DisplayName:       displayName,
		AuthMethod:        authMethod,
		CredentialVersion: credVersion,
		PolicyHash:        policyHash,
		UserAgent:         ua,
		RemoteIP:          s.clientIP(r),
		CreatedAt:         now,
		LastSeenAt:        now,
		ExpiresAt:         now.Add(s.cfg.AdminSessionTTL),
	}
	return rawToken, sess, nil
}

// The __Host- prefix requires Secure, Path=/ and no Domain. Plain HTTP is
// available only on loopback and keeps the narrower /admin cookie paths.
func (s *Server) adminCookieName(name string) string {
	if !s.isHTTPS() {
		return strings.TrimPrefix(name, "__Host-")
	}
	return name
}

func (s *Server) setAdminCookie(w http.ResponseWriter, c *http.Cookie) {
	c.Name = s.adminCookieName(c.Name)
	c.Secure = s.isHTTPS()
	if c.Secure {
		c.Path = "/"
	}
	http.SetCookie(w, c)
}

func (s *Server) setAdminSessionCookie(w http.ResponseWriter, rawToken string) {
	s.setAdminCookie(w, &http.Cookie{
		Name:     cookieAdminSession,
		Value:    rawToken,
		Path:     "/admin",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(s.cfg.AdminSessionTTL.Seconds()),
	})
}

func (s *Server) issueAdminSession(w http.ResponseWriter, r *http.Request, subject, displayName, authMethod string, credVersion int64) (*store.AdminSession, error) {
	rawToken, sess, err := s.buildAdminSession(r, subject, displayName, authMethod, credVersion)
	if err != nil {
		return nil, err
	}
	if err := s.store.CreateAdminSession(r.Context(), sess); err != nil {
		return nil, err
	}
	s.setAdminSessionCookie(w, rawToken)
	return sess, nil
}

func (s *Server) clearCookie(w http.ResponseWriter, name, path string, sameSite http.SameSite) {
	s.setAdminCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     path,
		HttpOnly: true,
		SameSite: sameSite,
		MaxAge:   -1,
	})
}

func canonicalHost(scheme, host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	if strings.EqualFold(scheme, "https") {
		h = strings.TrimSuffix(h, ":443")
	} else if strings.EqualFold(scheme, "http") {
		h = strings.TrimSuffix(h, ":80")
	}
	return h
}

func (s *Server) verifySameOrigin(r *http.Request) bool {
	sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
	if sfs == "cross-site" {
		return false
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	// Privacy extensions or pages previously loaded with Referrer-Policy: no-referrer
	// can emit "Origin: null" on genuine same-origin POSTs. Accept it only when the
	// browser's forbidden Sec-Fetch-Site header explicitly attests "same-origin".
	if strings.EqualFold(origin, "null") {
		return sfs == "same-origin"
	}
	parsedOrigin, err := url.Parse(origin)
	if err != nil || parsedOrigin.Host == "" {
		return false
	}
	originHost := canonicalHost(parsedOrigin.Scheme, parsedOrigin.Host)
	if originHost == canonicalHost(parsedOrigin.Scheme, r.Host) {
		return true
	}
	if parsedBase, err := url.Parse(s.cfg.BaseURL); err == nil && parsedBase.Host != "" {
		if originHost == canonicalHost(parsedBase.Scheme, parsedBase.Host) {
			return true
		}
	}
	return false
}

func (s *Server) requireAdminPost(w http.ResponseWriter, r *http.Request) (*store.AdminSession, bool) {
	sess, ok := s.currentAdminSession(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return nil, false
	}
	if !s.verifySameOrigin(r) {
		http.Error(w, "forbidden: cross-site request blocked", http.StatusForbidden)
		return nil, false
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return nil, false
	}
	csrf := r.FormValue("_csrf")
	if subtle.ConstantTimeCompare([]byte(csrf), []byte(sess.CSRFToken)) != 1 {
		http.Error(w, "forbidden: invalid csrf token", http.StatusForbidden)
		return nil, false
	}
	return sess, true
}

func (s *Server) setAdminPageHeaders(w http.ResponseWriter) string {
	setPublicPrivacyHeaders(w)
	// Admin pages submit same-origin POST forms; "no-referrer" causes browsers
	// (Safari/Chrome per Fetch spec) to send "Origin: null" on form POSTs.
	// "same-origin" preserves zero cross-origin referrer leakage while sending
	// the real Origin header for same-origin CSRF checks.
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("X-Frame-Options", "DENY")
	nonce := rand.Text()
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+nonce+"'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	return nonce
}

func (s *Server) verifyPasswordBounded(password, hash string) bool {
	s.pwSem <- struct{}{}
	defer func() { <-s.pwSem }()
	return auth.VerifyPassword(password, hash)
}

func (s *Server) hashPasswordBounded(password string) (string, error) {
	s.pwSem <- struct{}{}
	defer func() { <-s.pwSem }()
	return auth.HashPassword(password)
}

func (s *Server) handleAdminLogin(w http.ResponseWriter, r *http.Request) {
	if !s.verifySameOrigin(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if s.isOIDCOnly() {
		http.Redirect(w, r, "/admin?err="+url.QueryEscape("当前已启用强制 OIDC SSO 模式，已禁用本地账号与令牌网页登录"), http.StatusSeeOther)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		http.Redirect(w, r, "/admin?err="+url.QueryEscape("请求表单无效"), http.StatusSeeOther)
		return
	}
	now := s.now()
	ipKey := capRateKey("ip:", s.clientIP(r))
	if allowed, retry := s.loginLimiter.Allow(ipKey, now); !allowed {
		msg := fmt.Sprintf("尝试次数过多，请 %s 后重试", formatHumanDuration(retry))
		http.Redirect(w, r, "/admin?local=1&err="+url.QueryEscape(msg), http.StatusSeeOther)
		return
	}

	mode := strings.TrimSpace(r.FormValue("mode"))
	username := strings.TrimSpace(r.FormValue("username"))
	password := r.FormValue("password")
	token := strings.TrimSpace(r.FormValue("token"))

	if mode == "" {
		if username != "" || password != "" {
			mode = "password"
		} else {
			mode = "token"
		}
	}

	switch mode {
	case "password":
		userKey := capRateKey("user:", username)
		if allowed, retry := s.loginLimiter.Allow(userKey, now); !allowed {
			msg := fmt.Sprintf("尝试次数过多，请 %s 后重试", formatHumanDuration(retry))
			http.Redirect(w, r, "/admin?local=1&err="+url.QueryEscape(msg), http.StatusSeeOther)
			return
		}
		acc, err := s.store.GetAdminAccount(r.Context())
		if err != nil {
			s.loginLimiter.RecordFailure(ipKey, now)
			http.Redirect(w, r, "/admin?local=1&err="+url.QueryEscape("尚未配置独立管理员账号"), http.StatusSeeOther)
			return
		}
		nameMatch := subtle.ConstantTimeCompare([]byte(strings.ToLower(username)), []byte(strings.ToLower(acc.Username))) == 1
		pwMatch := s.verifyPasswordBounded(password, acc.PasswordHash)
		if !nameMatch || !pwMatch {
			s.loginLimiter.RecordFailure(ipKey, now)
			s.loginLimiter.RecordFailure(userKey, now)
			http.Redirect(w, r, "/admin?local=1&err="+url.QueryEscape("用户名或密码错误"), http.StatusSeeOther)
			return
		}

		// Password verified. If 2FA is enabled, create a server-tracked single-use challenge.
		if acc.TOTPEnabled {
			challengeID, err := auth.RandomTokenBase64URL(24)
			if err != nil {
				http.Redirect(w, r, "/admin?local=1&err="+url.QueryEscape("无法创建 2FA 验证会话"), http.StatusSeeOther)
				return
			}
			if err := s.store.CreateAdmin2FAChallenge(r.Context(), &store.Admin2FAChallenge{
				ChallengeID:       challengeID,
				Username:          acc.Username,
				CredentialVersion: acc.CredentialVersion,
				ExpiresAt:         now.Add(5 * time.Minute),
			}); err != nil {
				http.Redirect(w, r, "/admin?local=1&err="+url.QueryEscape("无法创建 2FA 验证会话"), http.StatusSeeOther)
				return
			}
			sealed, err := auth.SealJSON(s.cookieKey, "admin-2fa-challenge", pending2FAChallenge{
				ChallengeID:       challengeID,
				Username:          acc.Username,
				CredentialVersion: acc.CredentialVersion,
			}, now, 5*time.Minute)
			if err != nil {
				http.Redirect(w, r, "/admin?local=1&err="+url.QueryEscape("无法创建 2FA 验证会话"), http.StatusSeeOther)
				return
			}
			s.setAdminCookie(w, &http.Cookie{
				Name:     cookie2FAChallenge,
				Value:    sealed,
				Path:     "/admin",
				HttpOnly: true,
				SameSite: http.SameSiteStrictMode,
				MaxAge:   300,
			})
			http.Redirect(w, r, "/admin/login/2fa", http.StatusSeeOther)
			return
		}

		s.loginLimiter.Reset(ipKey)
		s.loginLimiter.Reset(userKey)
		if _, err := s.issueAdminSession(w, r, acc.Username, acc.Username, "password", acc.CredentialVersion); err != nil {
			http.Redirect(w, r, "/admin?local=1&err="+url.QueryEscape("创建会话失败"), http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/admin", http.StatusSeeOther)

	case "token":
		s.tokenLoginMu.Lock()
		defer s.tokenLoginMu.Unlock()
		allowed, _ := s.isTokenLoginAllowed(r.Context())
		if !allowed {
			http.Redirect(w, r, "/admin?local=1&err="+url.QueryEscape("已禁用管理员令牌网页登录，请使用独立账号或 OIDC"), http.StatusSeeOther)
			return
		}
		if !s.isAdminToken(token) {
			s.loginLimiter.RecordFailure(ipKey, now)
			http.Redirect(w, r, "/admin?local=1&err="+url.QueryEscape("管理员令牌无效"), http.StatusSeeOther)
			return
		}
		s.loginLimiter.Reset(ipKey)
		if _, err := s.issueAdminSession(w, r, "admin-token", "Admin Token", "token", 0); err != nil {
			http.Redirect(w, r, "/admin?local=1&err="+url.QueryEscape("创建会话失败"), http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/admin", http.StatusSeeOther)

	default:
		http.Redirect(w, r, "/admin?local=1&err="+url.QueryEscape("无效的登录方式"), http.StatusSeeOther)
	}
}

func (s *Server) handleAdmin2FAPage(w http.ResponseWriter, r *http.Request) {
	nonce := s.setAdminPageHeaders(w)
	if s.isOIDCOnly() {
		s.clearCookie(w, cookie2FAChallenge, "/admin", http.SameSiteStrictMode)
		http.Redirect(w, r, "/admin?err="+url.QueryEscape("当前已启用强制 OIDC SSO 模式"), http.StatusSeeOther)
		return
	}
	c, err := r.Cookie(s.adminCookieName(cookie2FAChallenge))
	if err != nil {
		http.Redirect(w, r, "/admin?local=1", http.StatusSeeOther)
		return
	}
	var ch pending2FAChallenge
	now := s.now()
	if err := auth.OpenJSON(s.cookieKey, "admin-2fa-challenge", c.Value, now, &ch); err != nil || ch.ChallengeID == "" {
		s.clearCookie(w, cookie2FAChallenge, "/admin", http.SameSiteStrictMode)
		http.Redirect(w, r, "/admin?local=1&err="+url.QueryEscape("两步验证会话已过期，请重新输入密码"), http.StatusSeeOther)
		return
	}
	if active, err := s.store.GetActiveAdmin2FAChallenge(r.Context(), ch.ChallengeID, now); err != nil || active.Username != ch.Username || active.CredentialVersion != ch.CredentialVersion {
		s.clearCookie(w, cookie2FAChallenge, "/admin", http.SameSiteStrictMode)
		http.Redirect(w, r, "/admin?local=1&err="+url.QueryEscape("两步验证会话已失效，请重新输入密码"), http.StatusSeeOther)
		return
	}
	_ = s.tmpl.ExecuteTemplate(w, "admin_2fa.html", map[string]any{
		"CSPNonce": nonce,
		"Username": ch.Username,
		"Error":    r.URL.Query().Get("err"),
	})
}

func (s *Server) handleAdmin2FAVerify(w http.ResponseWriter, r *http.Request) {
	if !s.verifySameOrigin(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if s.isOIDCOnly() {
		s.clearCookie(w, cookie2FAChallenge, "/admin", http.SameSiteStrictMode)
		http.Redirect(w, r, "/admin?err="+url.QueryEscape("当前已启用强制 OIDC SSO 模式"), http.StatusSeeOther)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		http.Redirect(w, r, "/admin/login/2fa?err="+url.QueryEscape("表单无效"), http.StatusSeeOther)
		return
	}
	code := strings.TrimSpace(r.FormValue("code"))

	// Capture verification timestamp AFTER reading request form so TOTP and challenge checks use fresh time.
	now := s.now()
	ipKey := capRateKey("ip:", s.clientIP(r))
	if allowed, retry := s.loginLimiter.Allow(ipKey, now); !allowed {
		msg := fmt.Sprintf("尝试次数过多，请 %s 后重试", formatHumanDuration(retry))
		http.Redirect(w, r, "/admin/login/2fa?err="+url.QueryEscape(msg), http.StatusSeeOther)
		return
	}

	c, err := r.Cookie(s.adminCookieName(cookie2FAChallenge))
	if err != nil {
		http.Redirect(w, r, "/admin?local=1&err="+url.QueryEscape("验证会话已过期，请重新登录"), http.StatusSeeOther)
		return
	}
	var ch pending2FAChallenge
	if err := auth.OpenJSON(s.cookieKey, "admin-2fa-challenge", c.Value, now, &ch); err != nil || ch.ChallengeID == "" {
		s.clearCookie(w, cookie2FAChallenge, "/admin", http.SameSiteStrictMode)
		http.Redirect(w, r, "/admin?local=1&err="+url.QueryEscape("验证会话已过期，请重新登录"), http.StatusSeeOther)
		return
	}

	userKey := capRateKey("user:", ch.Username)
	chKey := capRateKey("2fa-ch:", ch.ChallengeID)
	if allowed, retry := s.loginLimiter.Allow(userKey, now); !allowed {
		msg := fmt.Sprintf("尝试次数过多，请 %s 后重试", formatHumanDuration(retry))
		http.Redirect(w, r, "/admin/login/2fa?err="+url.QueryEscape(msg), http.StatusSeeOther)
		return
	}
	if allowed, _ := s.loginLimiter.Allow(chKey, now); !allowed {
		if invErr := s.store.InvalidateAdmin2FAChallenge(r.Context(), ch.ChallengeID, now); invErr != nil {
			log.Printf("droplane 2fa challenge invalidation error: %v", invErr)
		}
		s.clearCookie(w, cookie2FAChallenge, "/admin", http.SameSiteStrictMode)
		http.Redirect(w, r, "/admin?local=1&err="+url.QueryEscape("当前两步验证会话尝试次数过多，请重新登录"), http.StatusSeeOther)
		return
	}

	rawToken, sess, err := s.buildAdminSession(r, ch.Username, ch.Username, "", ch.CredentialVersion)
	if err != nil {
		http.Redirect(w, r, "/admin?local=1&err="+url.QueryEscape("创建会话失败"), http.StatusSeeOther)
		return
	}

	var decryptErr error
	_, err = s.store.ConsumeAdmin2FAAndCreateSession(
		r.Context(),
		ch.ChallengeID,
		ch.Username,
		ch.CredentialVersion,
		max2FAChallengeTries,
		now,
		func(acc *store.AdminAccount) (string, int64, []string, bool) {
			// Check TOTP first if decryptable; if the TOTP encryption key was rotated/lost,
			// still allow hashed emergency recovery codes to authenticate cleanly.
			secret, openErr := s.openTOTPSecret(acc.TOTPSecret)
			if openErr == nil {
				if ok, step := auth.VerifyTOTPCode(secret, code, now, acc.LastTOTPStep); ok {
					return "password+2fa", step, nil, true
				}
			}
			if matched, rem := auth.VerifyAndConsumeRecoveryCode(code, acc.RecoveryHashes); matched {
				return "password+recovery", 0, rem, true
			}
			if openErr != nil {
				decryptErr = openErr
			}
			return "", 0, nil, false
		},
		sess,
	)
	if errors.Is(err, store.ErrChallengeLocked) {
		s.loginLimiter.RecordFailure(ipKey, now)
		s.loginLimiter.RecordFailure(userKey, now)
		s.clearCookie(w, cookie2FAChallenge, "/admin", http.SameSiteStrictMode)
		http.Redirect(w, r, "/admin?local=1&err="+url.QueryEscape("当前两步验证会话失败次数过多，请重新登录"), http.StatusSeeOther)
		return
	}
	if errors.Is(err, store.ErrChallengeInvalid) {
		s.clearCookie(w, cookie2FAChallenge, "/admin", http.SameSiteStrictMode)
		http.Redirect(w, r, "/admin?local=1&err="+url.QueryEscape("验证会话已失效或账号状态已变更，请重新登录"), http.StatusSeeOther)
		return
	}
	if decryptErr != nil {
		log.Printf("droplane 2fa secret decrypt error (recovery code also did not match): %v", decryptErr)
		s.loginLimiter.RecordFailure(ipKey, now)
		s.loginLimiter.RecordFailure(userKey, now)
		http.Redirect(w, r, "/admin/login/2fa?err="+url.QueryEscape("服务端无法解密 2FA 密钥；请使用一次性恢复码或执行离线重置"), http.StatusSeeOther)
		return
	}
	if errors.Is(err, store.ErrInvalidCode) {
		s.loginLimiter.RecordFailure(ipKey, now)
		s.loginLimiter.RecordFailure(userKey, now)
		s.loginLimiter.RecordFailure(chKey, now)
		http.Redirect(w, r, "/admin/login/2fa?err="+url.QueryEscape("动态验证码或恢复码无效（或已被使用）"), http.StatusSeeOther)
		return
	}
	if err != nil {
		log.Printf("droplane 2fa verify persistence error: %v", err)
		http.Redirect(w, r, "/admin/login/2fa?err="+url.QueryEscape("验证状态保存失败，请重试"), http.StatusSeeOther)
		return
	}

	s.clearCookie(w, cookie2FAChallenge, "/admin", http.SameSiteStrictMode)
	s.loginLimiter.Reset(ipKey)
	s.loginLimiter.Reset(userKey)
	s.loginLimiter.Reset(chKey)
	s.setAdminSessionCookie(w, rawToken)
	http.Redirect(w, r, "/admin", http.StatusSeeOther)
}

func (s *Server) handleAdminOIDCLogin(w http.ResponseWriter, r *http.Request) {
	if s.oidc == nil {
		http.Redirect(w, r, "/admin?local=1&err="+url.QueryEscape("服务端未启用 OIDC"), http.StatusSeeOther)
		return
	}
	state, err := auth.RandomTokenBase64URL(24)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	nonce, err := auth.RandomTokenBase64URL(24)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	verifier, err := auth.RandomTokenBase64URL(32)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	authURL, err := s.oidc.AuthCodeURL(r.Context(), state, nonce, auth.CodeChallengeS256(verifier))
	if err != nil {
		log.Printf("droplane oidc auth url error: %s", sanitizeOIDCLogError(err))
		http.Redirect(w, r, "/admin?local=1&err="+url.QueryEscape("OIDC 服务发现失败，请检查 Issuer 配置与网络连通性"), http.StatusSeeOther)
		return
	}

	sealed, err := auth.SealJSON(s.cookieKey, "admin-oidc-state", oidcStateCookie{
		State:        state,
		Nonce:        nonce,
		CodeVerifier: verifier,
	}, s.now(), 10*time.Minute)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.setAdminCookie(w, &http.Cookie{
		Name:     cookieOIDCState,
		Value:    sealed,
		Path:     "/admin/auth/oidc",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   600,
	})
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (s *Server) handleAdminOIDCCallback(w http.ResponseWriter, r *http.Request) {
	if s.oidc == nil {
		http.Redirect(w, r, "/admin?local=1&err="+url.QueryEscape("服务端未启用 OIDC"), http.StatusSeeOther)
		return
	}
	s.clearCookie(w, cookieOIDCState, "/admin/auth/oidc", http.SameSiteLaxMode)

	if idpErr := strings.TrimSpace(r.URL.Query().Get("error")); idpErr != "" {
		log.Printf("droplane oidc idp returned error: %s", canonicalOIDCErrorCode(idpErr))
		http.Redirect(w, r, "/admin?local=1&err="+url.QueryEscape("OIDC 登录被身份提供方拒绝或已取消"), http.StatusSeeOther)
		return
	}

	c, err := r.Cookie(s.adminCookieName(cookieOIDCState))
	if err != nil {
		http.Redirect(w, r, "/admin?local=1&err="+url.QueryEscape("OIDC 状态 Cookie 缺失或已过期，请重试"), http.StatusSeeOther)
		return
	}
	var st oidcStateCookie
	if err := auth.OpenJSON(s.cookieKey, "admin-oidc-state", c.Value, s.now(), &st); err != nil {
		http.Redirect(w, r, "/admin?local=1&err="+url.QueryEscape("OIDC 状态已过期，请重新发起登录"), http.StatusSeeOther)
		return
	}

	gotState := r.URL.Query().Get("state")
	if subtle.ConstantTimeCompare([]byte(gotState), []byte(st.State)) != 1 {
		http.Redirect(w, r, "/admin?local=1&err="+url.QueryEscape("OIDC state 校验失败"), http.StatusSeeOther)
		return
	}

	code := strings.TrimSpace(r.URL.Query().Get("code"))
	identity, err := s.oidc.ExchangeAndVerify(r.Context(), code, st.CodeVerifier, st.Nonce, s.now())
	if err != nil {
		// Log sanitized error reason without leaking raw IdP URLs/tokens to browser query parameters.
		log.Printf("droplane oidc callback rejected: %s", sanitizeOIDCLogError(err))
		http.Redirect(w, r, "/admin?local=1&err="+url.QueryEscape("OIDC 登录验证未通过或当前账号未被授权"), http.StatusSeeOther)
		return
	}

	if _, err := s.issueAdminSession(w, r, identity.Subject, identity.DisplayLabel(), "oidc", 0); err != nil {
		http.Redirect(w, r, "/admin?local=1&err="+url.QueryEscape("创建会话失败"), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/admin", http.StatusSeeOther)
}

func canonicalOIDCErrorCode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "access_denied",
		"invalid_request",
		"unauthorized_client",
		"unsupported_response_type",
		"invalid_scope",
		"server_error",
		"temporarily_unavailable",
		"interaction_required",
		"login_required",
		"account_selection_required",
		"consent_required",
		"invalid_request_uri",
		"invalid_request_object",
		"request_not_supported",
		"request_uri_not_supported",
		"registration_not_supported":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return "unrecognized_error_code"
	}
}

func (s *Server) handleAdminLogout(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireAdminPost(w, r)
	if !ok {
		return
	}
	if err := s.store.DeleteAdminSession(r.Context(), sess.TokenHash); err != nil && !errors.Is(err, store.ErrNotFound) {
		log.Printf("droplane admin logout delete session error: %v", err)
		http.Redirect(w, r, "/admin?err="+url.QueryEscape("退出失败：服务端会话撤销未成功，请重试"), http.StatusSeeOther)
		return
	}
	s.clearCookie(w, cookieAdminSession, "/admin", http.SameSiteLaxMode)
	s.clearCookie(w, cookie2FAChallenge, "/admin", http.SameSiteStrictMode)
	s.clearCookie(w, cookie2FASetup, "/admin/security", http.SameSiteStrictMode)
	http.Redirect(w, r, "/admin?local=1", http.StatusSeeOther)
}

type adminSessionView struct {
	*store.AdminSession
	ShortID   string
	IsCurrent bool
}

func (s *Server) handleAdminSecurityPage(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.currentAdminSession(r)
	if !ok {
		http.Redirect(w, r, "/admin", http.StatusSeeOther)
		return
	}
	nonce := s.setAdminPageHeaders(w)
	ctx := r.Context()
	now := s.now()

	acc, err := s.store.GetAdminAccount(ctx)
	hasLocalAccount := err == nil && acc != nil
	tokenLoginAllowed, tokenLoginEnvForced := s.isTokenLoginAllowed(ctx)
	oidcOnly := s.isOIDCOnly()

	// Check pending 2FA enrollment cookie bound to the current session, username, and account credential version.
	var (
		pendingSecret       string
		pendingSecretPretty string
		pendingQRSVG        template.HTML
	)
	if !oidcOnly && hasLocalAccount && !acc.TOTPEnabled {
		if c, err := r.Cookie(s.adminCookieName(cookie2FASetup)); err == nil {
			var setup pending2FASetup
			if err := auth.OpenJSON(s.cookieKey, "admin-2fa-setup", c.Value, now, &setup); err == nil &&
				setup.Secret != "" &&
				setup.SessionHash == sess.TokenHash &&
				setup.Username == acc.Username &&
				setup.CredentialVersion == acc.CredentialVersion {
				pendingSecret = setup.Secret
				pendingSecretPretty = auth.FormatSecretGrouped(setup.Secret)
				uri := auth.TOTPURI("Droplane", acc.Username, setup.Secret)
				if svg, qrErr := artifact.GenerateQRSVG(uri); qrErr == nil {
					pendingQRSVG = template.HTML(svg)
				}
			}
		}
	}

	// Read and immediately consume one-time recovery codes flash cookie.
	var newRecoveryCodes []string
	if c, err := r.Cookie(s.adminCookieName(cookieRecoveryFlash)); err == nil {
		s.clearCookie(w, cookieRecoveryFlash, "/admin/security", http.SameSiteStrictMode)
		var flash recoveryFlashPayload
		if err := auth.OpenJSON(s.cookieKey, "admin-rc-flash", c.Value, now, &flash); err == nil {
			newRecoveryCodes = flash.Codes
		}
	}

	rawSessions, err := s.store.ListAdminSessions(ctx, now)
	if err != nil {
		http.Error(w, "无法读取会话列表", http.StatusInternalServerError)
		return
	}
	sessions := make([]adminSessionView, 0, len(rawSessions))
	for _, item := range rawSessions {
		short := item.TokenHash
		if len(short) > 12 {
			short = short[:12]
		}
		sessions = append(sessions, adminSessionView{
			AdminSession: item,
			ShortID:      short,
			IsCurrent:    item.TokenHash == sess.TokenHash,
		})
	}

	requireCurrentPassword := hasLocalAccount && strings.HasPrefix(sess.AuthMethod, "password")
	canDisableTokenLogin := hasLocalAccount || s.oidc != nil

	_ = s.tmpl.ExecuteTemplate(w, "admin_security.html", map[string]any{
		"CSPNonce":               nonce,
		"Session":                sess,
		"CSRFToken":              sess.CSRFToken,
		"Runtime":                s.buildRuntimeInfo(),
		"Account":                acc,
		"HasLocalAccount":        hasLocalAccount,
		"RequireCurrentPassword": requireCurrentPassword,
		"RecoveryCount": func() int {
			if acc != nil {
				return len(acc.RecoveryHashes)
			}
			return 0
		}(),
		"PendingTOTPSecret":    pendingSecret,
		"PendingTOTPPretty":    pendingSecretPretty,
		"PendingTOTPQR":        pendingQRSVG,
		"NewRecoveryCodes":     newRecoveryCodes,
		"TokenLoginAllowed":    tokenLoginAllowed,
		"TokenLoginEnvForced":  tokenLoginEnvForced,
		"CanDisableTokenLogin": canDisableTokenLogin,
		"OIDCEnabled":          s.oidc != nil,
		"OIDCOnly":             oidcOnly,
		"OIDC":                 s.cfg.OIDC,
		"OIDCRedirectURL":      s.cfg.BaseURL + "/admin/auth/oidc/callback",
		"Sessions":             sessions,
		"Notice":               r.URL.Query().Get("msg"),
		"Error":                r.URL.Query().Get("err"),
	})
}

func (s *Server) handleAdminUpdateAccount(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireAdminPost(w, r)
	if !ok {
		return
	}
	if s.isOIDCOnly() {
		http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("强制 OIDC SSO 模式下禁止在线创建或修改本地管理员账号"), http.StatusSeeOther)
		return
	}
	ctx := r.Context()
	username, err := auth.NormalizeUsername(r.FormValue("username"))
	if err != nil {
		http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("用户名不合法（需 2–64 位字母、数字、._-@）"), http.StatusSeeOther)
		return
	}
	newPassword := r.FormValue("new_password")
	confirmPassword := r.FormValue("confirm_password")
	if newPassword != confirmPassword {
		http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("两次输入的新密码不一致"), http.StatusSeeOther)
		return
	}

	existing, err := s.store.GetAdminAccount(ctx)
	var (
		hasExisting     bool
		expectedCredVer int64
	)
	if err == nil && existing != nil {
		hasExisting = true
		expectedCredVer = existing.CredentialVersion
	} else if !errors.Is(err, store.ErrNotFound) {
		log.Printf("droplane admin load account error: %v", err)
		http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("读取账号状态失败，请重试"), http.StatusSeeOther)
		return
	}
	if hasExisting && strings.HasPrefix(sess.AuthMethod, "password") {
		if !s.verifyPasswordBounded(r.FormValue("current_password"), existing.PasswordHash) {
			http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("当前密码校验失败"), http.StatusSeeOther)
			return
		}
	}

	pwHash, err := s.hashPasswordBounded(newPassword)
	if err != nil {
		http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("新密码至少需要 10 位字符"), http.StatusSeeOther)
		return
	}
	if _, err := s.store.UpdateAdminAccountBySessionAtomic(ctx, sess.TokenHash, hasExisting, expectedCredVer, username, pwHash, s.now()); err != nil {
		if errors.Is(err, store.ErrConflict) {
			s.clearCookie(w, cookieAdminSession, "/admin", http.SameSiteLaxMode)
			http.Redirect(w, r, "/admin?local=1&err="+url.QueryEscape("当前会话已失效或账号已被并发修改，请重新登录"), http.StatusSeeOther)
			return
		}
		log.Printf("droplane admin update account error: %v", err)
		http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("保存账号或下线其他会话失败，操作已回滚"), http.StatusSeeOther)
		return
	}

	msg := fmt.Sprintf("独立管理员账号 %s 已保存（其他设备会话已自动下线）", username)
	http.Redirect(w, r, "/admin/security?msg="+url.QueryEscape(msg), http.StatusSeeOther)
}

func (s *Server) handleAdmin2FABegin(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireAdminPost(w, r)
	if !ok {
		return
	}
	if s.isOIDCOnly() {
		http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("强制 OIDC SSO 模式下禁止配置本地 2FA"), http.StatusSeeOther)
		return
	}
	acc, err := s.store.GetAdminAccount(r.Context())
	if err != nil || acc == nil {
		http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("请先设置独立管理员用户名与密码，再开启 2FA"), http.StatusSeeOther)
		return
	}
	if acc.TOTPEnabled {
		http.Redirect(w, r, "/admin/security?msg="+url.QueryEscape("TOTP 两步验证已处于启用状态"), http.StatusSeeOther)
		return
	}
	secret, err := auth.GenerateTOTPSecret()
	if err != nil {
		http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("生成 TOTP 密钥失败"), http.StatusSeeOther)
		return
	}
	sealed, err := auth.SealJSON(s.cookieKey, "admin-2fa-setup", pending2FASetup{
		Username:          acc.Username,
		Secret:            secret,
		SessionHash:       sess.TokenHash,
		CredentialVersion: acc.CredentialVersion,
	}, s.now(), 10*time.Minute)
	if err != nil {
		http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("创建 2FA 绑定会话失败"), http.StatusSeeOther)
		return
	}
	s.setAdminCookie(w, &http.Cookie{
		Name:     cookie2FASetup,
		Value:    sealed,
		Path:     "/admin/security",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   600,
	})
	http.Redirect(w, r, "/admin/security", http.StatusSeeOther)
}

func (s *Server) handleAdmin2FAConfirm(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireAdminPost(w, r)
	if !ok {
		return
	}
	if s.isOIDCOnly() {
		s.clearCookie(w, cookie2FASetup, "/admin/security", http.SameSiteStrictMode)
		http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("强制 OIDC SSO 模式下禁止配置本地 2FA"), http.StatusSeeOther)
		return
	}
	now := s.now()
	c, err := r.Cookie(s.adminCookieName(cookie2FASetup))
	if err != nil {
		http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("2FA 绑定已超时，请重新开始配置"), http.StatusSeeOther)
		return
	}
	var setup pending2FASetup
	if err := auth.OpenJSON(s.cookieKey, "admin-2fa-setup", c.Value, now, &setup); err != nil {
		s.clearCookie(w, cookie2FASetup, "/admin/security", http.SameSiteStrictMode)
		http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("2FA 绑定已超时，请重新开始配置"), http.StatusSeeOther)
		return
	}
	if setup.SessionHash != sess.TokenHash || setup.Username == "" || setup.Secret == "" {
		s.clearCookie(w, cookie2FASetup, "/admin/security", http.SameSiteStrictMode)
		http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("2FA 绑定会话与当前登录状态不匹配，请重新开始配置"), http.StatusSeeOther)
		return
	}

	code := strings.TrimSpace(r.FormValue("code"))
	valid, step := auth.VerifyTOTPCode(setup.Secret, code, now, 0)
	if !valid {
		http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("6 位动态验证码不正确，请确认手机时间与密钥后重试"), http.StatusSeeOther)
		return
	}

	plainCodes, hashes, err := auth.GenerateRecoveryCodes(8)
	if err != nil {
		http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("生成恢复码失败"), http.StatusSeeOther)
		return
	}
	sealedSecret, err := s.sealTOTPSecret(setup.Secret)
	if err != nil {
		http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("加密 2FA 密钥失败"), http.StatusSeeOther)
		return
	}
	if _, err := s.store.EnableAdminTOTPAtomic(r.Context(), setup.Username, setup.CredentialVersion, sealedSecret, step, hashes, sess.TokenHash, now); err != nil {
		if errors.Is(err, store.ErrConflict) {
			s.clearCookie(w, cookie2FASetup, "/admin/security", http.SameSiteStrictMode)
			http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("账号状态已变更或 2FA 已启用，请重新开始配置"), http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("保存 2FA 配置失败"), http.StatusSeeOther)
		return
	}
	s.clearCookie(w, cookie2FASetup, "/admin/security", http.SameSiteStrictMode)

	s.setRecoveryFlash(w, plainCodes, now)
	http.Redirect(w, r, "/admin/security?msg="+url.QueryEscape("TOTP 两步验证已启用，请立即妥善保存下方 8 个一次性恢复码（仅展示本次）"), http.StatusSeeOther)
}

func (s *Server) handleAdmin2FARecovery(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireAdminPost(w, r)
	if !ok {
		return
	}
	if s.isOIDCOnly() {
		http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("强制 OIDC SSO 模式下禁止管理本地 2FA"), http.StatusSeeOther)
		return
	}
	now := s.now()
	code := strings.TrimSpace(r.FormValue("code"))
	plainCodes, hashes, err := auth.GenerateRecoveryCodes(8)
	if err != nil {
		http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("生成恢复码失败"), http.StatusSeeOther)
		return
	}
	err = s.store.RegenerateAdminRecoveryAtomic(r.Context(), sess.TokenHash, hashes, now, func(acc *store.AdminAccount) (int64, bool) {
		secret, openErr := s.openTOTPSecret(acc.TOTPSecret)
		if openErr != nil {
			return 0, false
		}
		valid, step := auth.VerifyTOTPCode(secret, code, now, acc.LastTOTPStep)
		return step, valid
	})
	if errors.Is(err, store.ErrConflict) {
		s.clearCookie(w, cookieAdminSession, "/admin", http.SameSiteLaxMode)
		http.Redirect(w, r, "/admin?local=1&err="+url.QueryEscape("当前会话已失效，请重新登录"), http.StatusSeeOther)
		return
	}
	if errors.Is(err, store.ErrNotFound) {
		http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("尚未启用 2FA"), http.StatusSeeOther)
		return
	}
	if errors.Is(err, store.ErrInvalidCode) {
		http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("请先输入当前有效的 6 位 TOTP 验证码以重新生成恢复码"), http.StatusSeeOther)
		return
	}
	if err != nil {
		http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("更新恢复码失败"), http.StatusSeeOther)
		return
	}
	s.setRecoveryFlash(w, plainCodes, now)
	http.Redirect(w, r, "/admin/security?msg="+url.QueryEscape("已重新生成 8 个一次性恢复码（旧恢复码已失效，仅展示本次）"), http.StatusSeeOther)
}

func sanitizeOIDCLogError(err error) string {
	if err == nil {
		return ""
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return "oidc_transport_error"
	}
	msg := err.Error()
	if strings.Contains(msg, "http://") || strings.Contains(msg, "https://") {
		return "oidc_endpoint_error"
	}
	return msg
}

func (s *Server) handleAdmin2FADisable(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireAdminPost(w, r)
	if !ok {
		return
	}
	if s.isOIDCOnly() {
		http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("强制 OIDC SSO 模式下禁止管理本地 2FA"), http.StatusSeeOther)
		return
	}
	now := s.now()
	code := strings.TrimSpace(r.FormValue("code"))
	err := s.store.DisableAdminTOTPWithVerifyAtomic(r.Context(), sess.TokenHash, now, func(acc *store.AdminAccount) bool {
		secret, openErr := s.openTOTPSecret(acc.TOTPSecret)
		if openErr == nil {
			if validTOTP, _ := auth.VerifyTOTPCode(secret, code, now, acc.LastTOTPStep); validTOTP {
				return true
			}
		}
		validRecovery, _ := auth.VerifyAndConsumeRecoveryCode(code, acc.RecoveryHashes)
		return validRecovery
	})
	if errors.Is(err, store.ErrNotFound) {
		http.Redirect(w, r, "/admin/security?msg="+url.QueryEscape("2FA 当前未启用"), http.StatusSeeOther)
		return
	}
	if errors.Is(err, store.ErrInvalidCode) {
		http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("停用 2FA 需输入当前有效的动态验证码或恢复码"), http.StatusSeeOther)
		return
	}
	if err != nil {
		http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("停用 2FA 失败"), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/admin/security?msg="+url.QueryEscape("已停用 TOTP 两步验证"), http.StatusSeeOther)
}

func (s *Server) handleAdminToggleTokenLogin(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireAdminPost(w, r)
	if !ok {
		return
	}
	if s.isOIDCOnly() {
		http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("该策略当前由 DROPLANE_ADMIN_OIDC_ONLY 强制锁定为禁用"), http.StatusSeeOther)
		return
	}
	if s.cfg.AdminAllowTokenLogin != nil {
		http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("该策略当前由环境变量 DROPLANE_ADMIN_ALLOW_TOKEN_LOGIN 强制控制"), http.StatusSeeOther)
		return
	}
	allow := r.FormValue("allow") == "1"
	if !allow {
		_, accErr := s.store.GetAdminAccount(r.Context())
		if accErr != nil && s.oidc == nil {
			http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("请先配置独立管理员账号或 OIDC，再关闭管理员令牌网页登录"), http.StatusSeeOther)
			return
		}
	}
	msg := "已禁用管理员令牌网页登录并注销所有令牌会话（CLI 与 REST API 不受影响）"
	if allow {
		msg = "已重新允许管理员令牌网页登录"
	}
	s.tokenLoginMu.Lock()
	err := s.store.SetTokenLogin(r.Context(), sess, allow, s.now())
	s.tokenLoginMu.Unlock()
	if err != nil {
		http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("保存登录策略失败"), http.StatusSeeOther)
		return
	}
	if !allow && sess.AuthMethod == "token" {
		s.clearCookie(w, cookieAdminSession, "/admin", http.SameSiteLaxMode)
		http.Redirect(w, r, "/admin?local=1", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/admin/security?msg="+url.QueryEscape(msg), http.StatusSeeOther)
}

func (s *Server) handleAdminRevokeSession(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireAdminPost(w, r)
	if !ok {
		return
	}
	targetHash := strings.TrimSpace(r.FormValue("token_hash"))
	if targetHash == "" {
		http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("无效的会话标识"), http.StatusSeeOther)
		return
	}
	if err := s.store.DeleteAdminSession(r.Context(), targetHash); errors.Is(err, store.ErrNotFound) {
		http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("指定会话不存在或已下线"), http.StatusSeeOther)
		return
	} else if err != nil {
		log.Printf("droplane revoke session error: %v", err)
		http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("下线指定会话失败，请重试"), http.StatusSeeOther)
		return
	}
	if targetHash == sess.TokenHash {
		s.clearCookie(w, cookieAdminSession, "/admin", http.SameSiteLaxMode)
		http.Redirect(w, r, "/admin?local=1", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/admin/security?msg="+url.QueryEscape("已下线指定会话"), http.StatusSeeOther)
}

func (s *Server) handleAdminRevokeOtherSessions(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireAdminPost(w, r)
	if !ok {
		return
	}
	n, err := s.store.DeleteOtherAdminSessions(r.Context(), sess.TokenHash)
	if err != nil {
		log.Printf("droplane revoke other sessions error: %v", err)
		http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("下线其他会话失败，请重试"), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/admin/security?msg="+url.QueryEscape(fmt.Sprintf("已下线其他 %d 个活跃会话", n)), http.StatusSeeOther)
}

func (s *Server) setRecoveryFlash(w http.ResponseWriter, codes []string, now time.Time) {
	sealed, err := auth.SealJSON(s.cookieKey, "admin-rc-flash", recoveryFlashPayload{Codes: codes}, now, 90*time.Second)
	if err != nil {
		return
	}
	s.setAdminCookie(w, &http.Cookie{
		Name:     cookieRecoveryFlash,
		Value:    sealed,
		Path:     "/admin/security",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   90,
	})
}
