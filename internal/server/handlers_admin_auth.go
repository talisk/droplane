package server

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/talisk/droplane/internal/artifact"
	"github.com/talisk/droplane/internal/auth"
	"github.com/talisk/droplane/internal/store"
)

const (
	cookieAdminSession   = "droplane_admin"
	cookie2FAChallenge   = "droplane_2fa"
	cookie2FASetup       = "droplane_2fa_setup"
	cookieOIDCState      = "droplane_oidc_state"
	cookieRecoveryFlash  = "droplane_rc_flash"
	settingAllowTokLogin = "allow_token_login"
)

type pending2FAChallenge struct {
	Username string `json:"u"`
}

type pending2FASetup struct {
	Username string `json:"u"`
	Secret   string `json:"s"`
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

func (s *Server) trustProxyHeaders() bool {
	if s.cfg.TrustProxyHeaders != nil {
		return *s.cfg.TrustProxyHeaders
	}
	host, _, err := net.SplitHostPort(s.cfg.ListenAddr)
	if err != nil {
		host = s.cfg.ListenAddr
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

func (s *Server) clientIP(r *http.Request) string {
	if s.trustProxyHeaders() {
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			first := strings.TrimSpace(strings.Split(xff, ",")[0])
			if first != "" {
				return first
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			return xri
		}
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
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

func (s *Server) isTokenLoginAllowed(ctx context.Context) (allowed bool, envForced bool) {
	if s.cfg.AdminAllowTokenLogin != nil {
		return *s.cfg.AdminAllowTokenLogin, true
	}
	val, found, err := s.store.GetAdminSetting(ctx, settingAllowTokLogin)
	if err != nil || !found {
		return true, false
	}
	return val != "0" && strings.ToLower(val) != "false", false
}

func (s *Server) currentAdminSession(r *http.Request) (*store.AdminSession, bool) {
	c, err := r.Cookie(cookieAdminSession)
	if err != nil || strings.TrimSpace(c.Value) == "" {
		return nil, false
	}
	tokenHash := auth.HashOpaqueToken(c.Value)
	now := s.now()
	sess, err := s.store.GetAdminSession(r.Context(), tokenHash, now)
	if err != nil {
		return nil, false
	}
	// Refresh last_seen_at at most every 5 minutes to avoid SQLite write amplification.
	if now.Sub(sess.LastSeenAt) >= 5*time.Minute {
		_ = s.store.TouchAdminSession(r.Context(), tokenHash, now)
		sess.LastSeenAt = now
	}
	return sess, true
}

func (s *Server) issueAdminSession(w http.ResponseWriter, r *http.Request, subject, displayName, authMethod string) (*store.AdminSession, error) {
	rawToken, err := auth.RandomTokenBase64URL(32)
	if err != nil {
		return nil, err
	}
	csrfToken, err := auth.RandomTokenBase64URL(24)
	if err != nil {
		return nil, err
	}
	now := s.now()
	ua := strings.TrimSpace(r.UserAgent())
	if len(ua) > 200 {
		ua = ua[:200]
	}
	sess := &store.AdminSession{
		TokenHash:   auth.HashOpaqueToken(rawToken),
		CSRFToken:   csrfToken,
		Subject:     subject,
		DisplayName: displayName,
		AuthMethod:  authMethod,
		UserAgent:   ua,
		RemoteIP:    s.clientIP(r),
		CreatedAt:   now,
		LastSeenAt:  now,
		ExpiresAt:   now.Add(s.cfg.AdminSessionTTL),
	}
	if err := s.store.CreateAdminSession(r.Context(), sess); err != nil {
		return nil, err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     cookieAdminSession,
		Value:    rawToken,
		Path:     "/admin",
		HttpOnly: true,
		Secure:   s.isHTTPS(),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(s.cfg.AdminSessionTTL.Seconds()),
	})
	return sess, nil
}

func (s *Server) clearCookie(w http.ResponseWriter, name, path string, sameSite http.SameSite) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     path,
		HttpOnly: true,
		Secure:   s.isHTTPS(),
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

func (s *Server) setAdminPageHeaders(w http.ResponseWriter) {
	setPublicPrivacyHeaders(w)
	// Admin pages submit same-origin POST forms; "no-referrer" causes browsers
	// (Safari/Chrome per Fetch spec) to send "Origin: null" on form POSTs.
	// "same-origin" preserves zero cross-origin referrer leakage while sending
	// the real Origin header for same-origin CSRF checks.
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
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
	if err := r.ParseForm(); err != nil {
		http.Redirect(w, r, "/admin?err="+url.QueryEscape("请求表单无效"), http.StatusSeeOther)
		return
	}
	now := s.now()
	ipKey := "ip:" + s.clientIP(r)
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
		userKey := "user:" + strings.ToLower(username)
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

		// Password verified. If 2FA is enabled, issue encrypted short-lived challenge cookie.
		if acc.TOTPEnabled {
			sealed, err := auth.SealJSON(s.cfg.AdminToken, "admin-2fa-challenge", pending2FAChallenge{Username: acc.Username}, now, 5*time.Minute)
			if err != nil {
				http.Redirect(w, r, "/admin?local=1&err="+url.QueryEscape("无法创建 2FA 验证会话"), http.StatusSeeOther)
				return
			}
			http.SetCookie(w, &http.Cookie{
				Name:     cookie2FAChallenge,
				Value:    sealed,
				Path:     "/admin",
				HttpOnly: true,
				Secure:   s.isHTTPS(),
				SameSite: http.SameSiteStrictMode,
				MaxAge:   300,
			})
			http.Redirect(w, r, "/admin/login/2fa", http.StatusSeeOther)
			return
		}

		s.loginLimiter.Reset(ipKey)
		s.loginLimiter.Reset(userKey)
		if _, err := s.issueAdminSession(w, r, acc.Username, acc.Username, "password"); err != nil {
			http.Redirect(w, r, "/admin?local=1&err="+url.QueryEscape("创建会话失败"), http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/admin", http.StatusSeeOther)

	case "token":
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
		if _, err := s.issueAdminSession(w, r, "admin-token", "Admin Token", "token"); err != nil {
			http.Redirect(w, r, "/admin?local=1&err="+url.QueryEscape("创建会话失败"), http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/admin", http.StatusSeeOther)

	default:
		http.Redirect(w, r, "/admin?local=1&err="+url.QueryEscape("无效的登录方式"), http.StatusSeeOther)
	}
}

func (s *Server) handleAdmin2FAPage(w http.ResponseWriter, r *http.Request) {
	s.setAdminPageHeaders(w)
	c, err := r.Cookie(cookie2FAChallenge)
	if err != nil {
		http.Redirect(w, r, "/admin?local=1", http.StatusSeeOther)
		return
	}
	var ch pending2FAChallenge
	if err := auth.OpenJSON(s.cfg.AdminToken, "admin-2fa-challenge", c.Value, s.now(), &ch); err != nil {
		s.clearCookie(w, cookie2FAChallenge, "/admin", http.SameSiteStrictMode)
		http.Redirect(w, r, "/admin?local=1&err="+url.QueryEscape("两步验证会话已过期，请重新输入密码"), http.StatusSeeOther)
		return
	}
	_ = s.tmpl.ExecuteTemplate(w, "admin_2fa.html", map[string]any{
		"Username": ch.Username,
		"Error":    r.URL.Query().Get("err"),
	})
}

func (s *Server) handleAdmin2FAVerify(w http.ResponseWriter, r *http.Request) {
	if !s.verifySameOrigin(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	now := s.now()
	ipKey := "ip:" + s.clientIP(r)
	if allowed, retry := s.loginLimiter.Allow(ipKey, now); !allowed {
		msg := fmt.Sprintf("尝试次数过多，请 %s 后重试", formatHumanDuration(retry))
		http.Redirect(w, r, "/admin/login/2fa?err="+url.QueryEscape(msg), http.StatusSeeOther)
		return
	}

	c, err := r.Cookie(cookie2FAChallenge)
	if err != nil {
		http.Redirect(w, r, "/admin?local=1&err="+url.QueryEscape("验证会话已过期，请重新登录"), http.StatusSeeOther)
		return
	}
	var ch pending2FAChallenge
	if err := auth.OpenJSON(s.cfg.AdminToken, "admin-2fa-challenge", c.Value, now, &ch); err != nil {
		s.clearCookie(w, cookie2FAChallenge, "/admin", http.SameSiteStrictMode)
		http.Redirect(w, r, "/admin?local=1&err="+url.QueryEscape("验证会话已过期，请重新登录"), http.StatusSeeOther)
		return
	}

	if err := r.ParseForm(); err != nil {
		http.Redirect(w, r, "/admin/login/2fa?err="+url.QueryEscape("表单无效"), http.StatusSeeOther)
		return
	}
	code := strings.TrimSpace(r.FormValue("code"))
	acc, err := s.store.GetAdminAccount(r.Context())
	if err != nil || !acc.TOTPEnabled || !strings.EqualFold(acc.Username, ch.Username) {
		s.clearCookie(w, cookie2FAChallenge, "/admin", http.SameSiteStrictMode)
		http.Redirect(w, r, "/admin?local=1&err="+url.QueryEscape("账号状态已变更，请重新登录"), http.StatusSeeOther)
		return
	}

	authMethod := ""
	if ok, step := auth.VerifyTOTPCode(acc.TOTPSecret, code, now, acc.LastTOTPStep); ok {
		_ = s.store.UpdateAdminTOTPStep(r.Context(), step, now)
		authMethod = "password+2fa"
	} else if matched, rem := auth.VerifyAndConsumeRecoveryCode(code, acc.RecoveryHashes); matched {
		_ = s.store.UpdateAdminRecoveryHashes(r.Context(), rem, now)
		authMethod = "password+recovery"
	}

	if authMethod == "" {
		s.loginLimiter.RecordFailure(ipKey, now)
		s.loginLimiter.RecordFailure("user:"+strings.ToLower(acc.Username), now)
		http.Redirect(w, r, "/admin/login/2fa?err="+url.QueryEscape("动态验证码或恢复码无效（或已被使用）"), http.StatusSeeOther)
		return
	}

	s.clearCookie(w, cookie2FAChallenge, "/admin", http.SameSiteStrictMode)
	s.loginLimiter.Reset(ipKey)
	s.loginLimiter.Reset("user:" + strings.ToLower(acc.Username))
	if _, err := s.issueAdminSession(w, r, acc.Username, acc.Username, authMethod); err != nil {
		http.Redirect(w, r, "/admin?local=1&err="+url.QueryEscape("创建会话失败"), http.StatusSeeOther)
		return
	}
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
		log.Printf("droplane oidc auth url error: %v", err)
		http.Redirect(w, r, "/admin?local=1&err="+url.QueryEscape("OIDC 服务发现失败，请检查 Issuer 配置与网络连通性"), http.StatusSeeOther)
		return
	}

	sealed, err := auth.SealJSON(s.cfg.AdminToken, "admin-oidc-state", oidcStateCookie{
		State:        state,
		Nonce:        nonce,
		CodeVerifier: verifier,
	}, s.now(), 10*time.Minute)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     cookieOIDCState,
		Value:    sealed,
		Path:     "/admin/auth/oidc",
		HttpOnly: true,
		Secure:   s.isHTTPS(),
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
		desc := strings.TrimSpace(r.URL.Query().Get("error_description"))
		msg := "OIDC 登录被拒绝：" + idpErr
		if desc != "" && len(desc) < 120 {
			msg += " (" + desc + ")"
		}
		http.Redirect(w, r, "/admin?local=1&err="+url.QueryEscape(msg), http.StatusSeeOther)
		return
	}

	c, err := r.Cookie(cookieOIDCState)
	if err != nil {
		http.Redirect(w, r, "/admin?local=1&err="+url.QueryEscape("OIDC 状态 Cookie 缺失或已过期，请重试"), http.StatusSeeOther)
		return
	}
	var st oidcStateCookie
	if err := auth.OpenJSON(s.cfg.AdminToken, "admin-oidc-state", c.Value, s.now(), &st); err != nil {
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
		log.Printf("droplane oidc callback error: %v", err)
		http.Redirect(w, r, "/admin?local=1&err="+url.QueryEscape("OIDC 验证未通过："+err.Error()), http.StatusSeeOther)
		return
	}

	if _, err := s.issueAdminSession(w, r, identity.Subject, identity.DisplayLabel(), "oidc"); err != nil {
		http.Redirect(w, r, "/admin?local=1&err="+url.QueryEscape("创建会话失败"), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/admin", http.StatusSeeOther)
}

func (s *Server) handleAdminLogout(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireAdminPost(w, r)
	if !ok {
		return
	}
	_ = s.store.DeleteAdminSession(r.Context(), sess.TokenHash)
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
	s.setAdminPageHeaders(w)
	ctx := r.Context()
	now := s.now()

	acc, err := s.store.GetAdminAccount(ctx)
	hasLocalAccount := err == nil && acc != nil
	tokenLoginAllowed, tokenLoginEnvForced := s.isTokenLoginAllowed(ctx)

	// Check pending 2FA enrollment cookie (if user clicked "开始配置 2FA").
	var (
		pendingSecret       string
		pendingSecretPretty string
		pendingQRSVG        template.HTML
	)
	if hasLocalAccount && !acc.TOTPEnabled {
		if c, err := r.Cookie(cookie2FASetup); err == nil {
			var setup pending2FASetup
			if err := auth.OpenJSON(s.cfg.AdminToken, "admin-2fa-setup", c.Value, now, &setup); err == nil && setup.Secret != "" {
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
	if c, err := r.Cookie(cookieRecoveryFlash); err == nil {
		s.clearCookie(w, cookieRecoveryFlash, "/admin/security", http.SameSiteStrictMode)
		var flash recoveryFlashPayload
		if err := auth.OpenJSON(s.cfg.AdminToken, "admin-rc-flash", c.Value, now, &flash); err == nil {
			newRecoveryCodes = flash.Codes
		}
	}

	rawSessions, _ := s.store.ListAdminSessions(ctx, now)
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
		"Session":                sess,
		"CSRFToken":              sess.CSRFToken,
		"Runtime":                s.buildRuntimeInfo(),
		"Account":                acc,
		"HasLocalAccount":        hasLocalAccount,
		"RequireCurrentPassword": requireCurrentPassword,
		"RecoveryCount":          func() int { if acc != nil { return len(acc.RecoveryHashes) }; return 0 }(),
		"PendingTOTPSecret":      pendingSecret,
		"PendingTOTPPretty":      pendingSecretPretty,
		"PendingTOTPQR":          pendingQRSVG,
		"NewRecoveryCodes":       newRecoveryCodes,
		"TokenLoginAllowed":      tokenLoginAllowed,
		"TokenLoginEnvForced":    tokenLoginEnvForced,
		"CanDisableTokenLogin":   canDisableTokenLogin,
		"OIDCEnabled":            s.oidc != nil,
		"OIDC":                   s.cfg.OIDC,
		"OIDCRedirectURL":        s.cfg.BaseURL + "/admin/auth/oidc/callback",
		"Sessions":               sessions,
		"Notice":                 r.URL.Query().Get("msg"),
		"Error":                  r.URL.Query().Get("err"),
	})
}

func (s *Server) handleAdminUpdateAccount(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireAdminPost(w, r)
	if !ok {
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
	hasExisting := err == nil && existing != nil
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
	if err := s.store.UpsertAdminAccount(ctx, username, pwHash, s.now()); err != nil {
		http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("保存账号失败"), http.StatusSeeOther)
		return
	}
	// Revoke all other sessions on password rotation.
	_, _ = s.store.DeleteOtherAdminSessions(ctx, sess.TokenHash)

	msg := fmt.Sprintf("独立管理员账号 %s 已保存（其他设备会话已自动下线）", username)
	http.Redirect(w, r, "/admin/security?msg="+url.QueryEscape(msg), http.StatusSeeOther)
}

func (s *Server) handleAdmin2FABegin(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdminPost(w, r); !ok {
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
	sealed, err := auth.SealJSON(s.cfg.AdminToken, "admin-2fa-setup", pending2FASetup{
		Username: acc.Username,
		Secret:   secret,
	}, s.now(), 10*time.Minute)
	if err != nil {
		http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("创建 2FA 绑定会话失败"), http.StatusSeeOther)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     cookie2FASetup,
		Value:    sealed,
		Path:     "/admin/security",
		HttpOnly: true,
		Secure:   s.isHTTPS(),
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
	now := s.now()
	c, err := r.Cookie(cookie2FASetup)
	if err != nil {
		http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("2FA 绑定已超时，请重新开始配置"), http.StatusSeeOther)
		return
	}
	var setup pending2FASetup
	if err := auth.OpenJSON(s.cfg.AdminToken, "admin-2fa-setup", c.Value, now, &setup); err != nil {
		s.clearCookie(w, cookie2FASetup, "/admin/security", http.SameSiteStrictMode)
		http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("2FA 绑定已超时，请重新开始配置"), http.StatusSeeOther)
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
	if err := s.store.EnableAdminTOTP(r.Context(), setup.Secret, step, hashes, now); err != nil {
		http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("保存 2FA 配置失败"), http.StatusSeeOther)
		return
	}
	s.clearCookie(w, cookie2FASetup, "/admin/security", http.SameSiteStrictMode)
	_, _ = s.store.DeleteOtherAdminSessions(r.Context(), sess.TokenHash)

	s.setRecoveryFlash(w, plainCodes, now)
	http.Redirect(w, r, "/admin/security?msg="+url.QueryEscape("TOTP 两步验证已启用，请立即妥善保存下方 8 个一次性恢复码（仅展示本次）"), http.StatusSeeOther)
}

func (s *Server) handleAdmin2FARecovery(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdminPost(w, r); !ok {
		return
	}
	now := s.now()
	acc, err := s.store.GetAdminAccount(r.Context())
	if err != nil || !acc.TOTPEnabled {
		http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("尚未启用 2FA"), http.StatusSeeOther)
		return
	}
	valid, step := auth.VerifyTOTPCode(acc.TOTPSecret, strings.TrimSpace(r.FormValue("code")), now, acc.LastTOTPStep)
	if !valid {
		http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("请先输入当前有效的 6 位 TOTP 验证码以重新生成恢复码"), http.StatusSeeOther)
		return
	}
	_ = s.store.UpdateAdminTOTPStep(r.Context(), step, now)

	plainCodes, hashes, err := auth.GenerateRecoveryCodes(8)
	if err != nil {
		http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("生成恢复码失败"), http.StatusSeeOther)
		return
	}
	if err := s.store.UpdateAdminRecoveryHashes(r.Context(), hashes, now); err != nil {
		http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("更新恢复码失败"), http.StatusSeeOther)
		return
	}
	s.setRecoveryFlash(w, plainCodes, now)
	http.Redirect(w, r, "/admin/security?msg="+url.QueryEscape("已重新生成 8 个一次性恢复码（旧恢复码已失效，仅展示本次）"), http.StatusSeeOther)
}

func (s *Server) handleAdmin2FADisable(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdminPost(w, r); !ok {
		return
	}
	now := s.now()
	acc, err := s.store.GetAdminAccount(r.Context())
	if err != nil || !acc.TOTPEnabled {
		http.Redirect(w, r, "/admin/security?msg="+url.QueryEscape("2FA 当前未启用"), http.StatusSeeOther)
		return
	}
	code := strings.TrimSpace(r.FormValue("code"))
	validTOTP, _ := auth.VerifyTOTPCode(acc.TOTPSecret, code, now, acc.LastTOTPStep)
	validRecovery, _ := auth.VerifyAndConsumeRecoveryCode(code, acc.RecoveryHashes)
	if !validTOTP && !validRecovery {
		http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("停用 2FA 需输入当前有效的动态验证码或恢复码"), http.StatusSeeOther)
		return
	}
	if err := s.store.DisableAdminTOTP(r.Context(), now); err != nil {
		http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("停用 2FA 失败"), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/admin/security?msg="+url.QueryEscape("已停用 TOTP 两步验证"), http.StatusSeeOther)
}

func (s *Server) handleAdminToggleTokenLogin(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdminPost(w, r); !ok {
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
	val := "0"
	msg := "已禁用管理员令牌网页登录（CLI 与 REST API 不受影响）"
	if allow {
		val = "1"
		msg = "已重新允许管理员令牌网页登录"
	}
	if err := s.store.SetAdminSetting(r.Context(), settingAllowTokLogin, val, s.now()); err != nil {
		http.Redirect(w, r, "/admin/security?err="+url.QueryEscape("保存登录策略失败"), http.StatusSeeOther)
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
	_ = s.store.DeleteAdminSession(r.Context(), targetHash)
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
	n, _ := s.store.DeleteOtherAdminSessions(r.Context(), sess.TokenHash)
	http.Redirect(w, r, "/admin/security?msg="+url.QueryEscape(fmt.Sprintf("已下线其他 %d 个活跃会话", n)), http.StatusSeeOther)
}

func (s *Server) setRecoveryFlash(w http.ResponseWriter, codes []string, now time.Time) {
	sealed, err := auth.SealJSON(s.cfg.AdminToken, "admin-rc-flash", recoveryFlashPayload{Codes: codes}, now, 90*time.Second)
	if err != nil {
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     cookieRecoveryFlash,
		Value:    sealed,
		Path:     "/admin/security",
		HttpOnly: true,
		Secure:   s.isHTTPS(),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   90,
	})
}
