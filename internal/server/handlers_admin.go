package server

import (
	"net/http"
	"os"
	"strings"

	"github.com/talisk/droplane/internal/model"
	"github.com/talisk/droplane/internal/store"
)

func (s *Server) handleAdminIndex(w http.ResponseWriter, r *http.Request) {
	setPublicPrivacyHeaders(w)
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")

	authed := s.isAdminSession(r)
	if !authed {
		_ = s.tmpl.ExecuteTemplate(w, "admin.html", map[string]any{
			"Authenticated": false,
			"Error":         r.URL.Query().Get("err"),
		})
		return
	}

	appFilter := strings.TrimSpace(r.URL.Query().Get("app"))
	kindFilter := model.Kind(strings.TrimSpace(r.URL.Query().Get("kind")))
	includeClosed := r.URL.Query().Get("all") == "1"

	releases, _ := s.store.List(r.Context(), store.ListFilter{
		AppSlug:       appFilter,
		Kind:          kindFilter,
		IncludeClosed: includeClosed,
		Limit:         200,
	})
	rows := make([]model.ReleaseResponse, 0, len(releases))
	for _, item := range releases {
		rows = append(rows, s.buildResponse(item))
	}
	groups, _ := s.store.ListGroups(r.Context(), appFilter, includeClosed, 50)
	groupRows := make([]model.ReleaseGroupResponse, 0, len(groups))
	for _, g := range groups {
		groupRows = append(groupRows, s.buildGroupResponse(r.Context(), g, !includeClosed))
	}
	st, _ := s.store.Stats(r.Context(), s.now())
	var usagePct float64
	if s.cfg.MaxStorageBytes > 0 {
		usagePct = float64(st.TotalBytes) / float64(s.cfg.MaxStorageBytes) * 100
		if usagePct > 100 {
			usagePct = 100
		}
	}

	_ = s.tmpl.ExecuteTemplate(w, "admin.html", map[string]any{
		"Authenticated":   true,
		"Releases":        rows,
		"Groups":          groupRows,
		"Stats":           st,
		"MaxStorageBytes": s.cfg.MaxStorageBytes,
		"UsagePct":        usagePct,
		"AppFilter":       appFilter,
		"KindFilter":      string(kindFilter),
		"IncludeClosed":   includeClosed,
		"PreviewDomain":   s.cfg.PreviewDomain,
		"ZSignEnabled":    s.cfg.ZSign.Enabled(),
		"Notice":          r.URL.Query().Get("msg"),
	})
}

func (s *Server) handleAdminLogin(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Redirect(w, r, "/admin?err=invalid+form", http.StatusSeeOther)
		return
	}
	token := strings.TrimSpace(r.FormValue("token"))
	if !s.isAdminToken(token) {
		http.Redirect(w, r, "/admin?err=invalid+token", http.StatusSeeOther)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "droplane_admin",
		Value:    s.adminSessionCookieValue(),
		Path:     "/admin",
		HttpOnly: true,
		Secure:   strings.HasPrefix(s.cfg.BaseURL, "https://"),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   7 * 24 * 3600,
	})
	http.Redirect(w, r, "/admin", http.StatusSeeOther)
}

func (s *Server) handleAdminLogout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     "droplane_admin",
		Value:    "",
		Path:     "/admin",
		HttpOnly: true,
		Secure:   strings.HasPrefix(s.cfg.BaseURL, "https://"),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
	http.Redirect(w, r, "/admin", http.StatusSeeOther)
}

func (s *Server) handleAdminRevoke(w http.ResponseWriter, r *http.Request) {
	if !s.isAdminSession(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	token, ok := model.NormalizeToken(r.PathValue("token"))
	if !ok {
		http.Redirect(w, r, "/admin?msg=invalid+token", http.StatusSeeOther)
		return
	}
	if err := s.store.Revoke(r.Context(), token, s.now()); err == nil {
		_ = os.RemoveAll(s.artifactDir(token))
	}
	http.Redirect(w, r, "/admin?msg=revoked", http.StatusSeeOther)
}

func (s *Server) handleAdminRevokeGroup(w http.ResponseWriter, r *http.Request) {
	if !s.isAdminSession(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	token, ok := model.NormalizeToken(r.PathValue("token"))
	if !ok {
		http.Redirect(w, r, "/admin?msg=invalid+group+token", http.StatusSeeOther)
		return
	}
	_ = s.store.RevokeGroup(r.Context(), token, s.now())
	http.Redirect(w, r, "/admin?msg=group+revoked", http.StatusSeeOther)
}

func (s *Server) handleAdminGC(w http.ResponseWriter, r *http.Request) {
	if !s.isAdminSession(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	_, _, _ = s.RunGC(r.Context())
	http.Redirect(w, r, "/admin?msg=gc+completed", http.StatusSeeOther)
}
