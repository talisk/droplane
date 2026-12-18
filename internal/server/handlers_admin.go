package server

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/talisk/droplane/internal/model"
	"github.com/talisk/droplane/internal/store"
)

type adminReleaseRow struct {
	model.ReleaseResponse
	IsActive  bool
	IsExpired bool
	IsRevoked bool
}

type adminGroupRow struct {
	model.ReleaseGroupResponse
	IsActive       bool
	IsExpired      bool
	IsRevoked      bool
	TotalChildren  int
	ActiveChildren int
}

type adminRuntimeInfo struct {
	Version           string
	Commit            string
	Uptime            string
	BaseURL           string
	PreviewDomain     string
	DefaultTTL        time.Duration
	MaxUploadBytes    int64
	MaxStorageBytes   int64
	MaxReleasesPerApp int
	GCInterval        time.Duration
	BarkEnabled       bool
	WebhookEnabled    bool
	ZSignEnabled      bool
	UploadTokenCount  int
}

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

	now := s.now()
	ctx := r.Context()
	appFilter := strings.TrimSpace(r.URL.Query().Get("app"))
	kindFilter := model.Kind(strings.TrimSpace(r.URL.Query().Get("kind")))
	queryFilter := strings.TrimSpace(r.URL.Query().Get("q"))
	includeClosed := r.URL.Query().Get("all") == "1"

	apps, _ := s.store.ListAppSummaries(ctx, now)
	appFilterInList := false
	for _, a := range apps {
		if a.AppSlug == appFilter {
			appFilterInList = true
			break
		}
	}
	releases, _ := s.store.List(ctx, store.ListFilter{
		AppSlug:       appFilter,
		Kind:          kindFilter,
		Query:         queryFilter,
		IncludeClosed: includeClosed,
		Limit:         500,
		Now:           now,
	})
	rows := make([]adminReleaseRow, 0, len(releases))
	for _, item := range releases {
		isRevoked := item.RevokedAt != nil
		isExpired := !isRevoked && item.ExpiresAt != nil && !now.Before(*item.ExpiresAt)
		rows = append(rows, adminReleaseRow{
			ReleaseResponse: s.buildResponse(item),
			IsActive:        !isRevoked && !isExpired,
			IsExpired:       isExpired,
			IsRevoked:       isRevoked,
		})
	}

	groups, _ := s.store.ListGroupsAt(ctx, appFilter, queryFilter, includeClosed, 100, now)
	groupRows := make([]adminGroupRow, 0, len(groups))
	for _, g := range groups {
		isRevoked := g.RevokedAt != nil
		isExpired := !isRevoked && g.ExpiresAt != nil && !now.Before(*g.ExpiresAt)
		resp := s.buildGroupResponse(ctx, g, !includeClosed)
		activeChildren := 0
		for _, tok := range g.ReleaseTokens {
			if child, err := s.store.Get(ctx, tok); err == nil && child.IsActive(now) {
				activeChildren++
			}
		}
		groupRows = append(groupRows, adminGroupRow{
			ReleaseGroupResponse: resp,
			IsActive:             !isRevoked && !isExpired,
			IsExpired:            isExpired,
			IsRevoked:            isRevoked,
			TotalChildren:        len(g.ReleaseTokens),
			ActiveChildren:       activeChildren,
		})
	}

	st, _ := s.store.Stats(ctx, now)
	storage := s.InspectStorage(ctx)
	usedBytes := storage.ArtifactDiskBytes
	if st.TotalBytes > usedBytes {
		usedBytes = st.TotalBytes
	}
	var usagePct float64
	if s.cfg.MaxStorageBytes > 0 {
		usagePct = float64(usedBytes) / float64(s.cfg.MaxStorageBytes) * 100
		if usagePct > 100 {
			usagePct = 100
		}
	}

	uptime := time.Since(s.startedAt)
	if uptime < 0 {
		uptime = 0
	}
	version := s.cfg.Version
	if version == "" {
		version = "dev"
	}
	commit := s.cfg.Commit
	if commit == "" {
		commit = "local"
	}

	runtimeInfo := adminRuntimeInfo{
		Version:           version,
		Commit:            commit,
		Uptime:            formatHumanDuration(uptime),
		BaseURL:           s.cfg.BaseURL,
		PreviewDomain:     s.cfg.PreviewDomain,
		DefaultTTL:        s.cfg.DefaultTTL,
		MaxUploadBytes:    s.cfg.MaxUploadBytes,
		MaxStorageBytes:   s.cfg.MaxStorageBytes,
		MaxReleasesPerApp: s.cfg.MaxReleasesPerApp,
		GCInterval:        s.cfg.GCInterval,
		BarkEnabled:       s.cfg.BarkURL != "",
		WebhookEnabled:    s.cfg.WebhookURL != "",
		ZSignEnabled:      s.cfg.ZSign.Enabled(),
		UploadTokenCount:  len(s.cfg.UploadTokens),
	}

	_ = s.tmpl.ExecuteTemplate(w, "admin.html", map[string]any{
		"Authenticated":   true,
		"Apps":            apps,
		"Releases":        rows,
		"Groups":          groupRows,
		"Stats":           st,
		"Storage":         storage,
		"UsedBytes":       usedBytes,
		"MaxStorageBytes": s.cfg.MaxStorageBytes,
		"UsagePct":        usagePct,
		"Runtime":         runtimeInfo,
		"AppFilter":       appFilter,
		"AppFilterInList": appFilterInList,
		"KindFilter":      string(kindFilter),
		"QueryFilter":     queryFilter,
		"IncludeClosed":   includeClosed,
		"HasFilter":       appFilter != "" || kindFilter != "" || queryFilter != "" || includeClosed,
		"PreviewDomain":   s.cfg.PreviewDomain,
		"ZSignEnabled":    s.cfg.ZSign.Enabled(),
		"Notice":          r.URL.Query().Get("msg"),
	})
}

func adminRedirectURL(r *http.Request, msg string) string {
	vals := url.Values{}
	if app := strings.TrimSpace(r.FormValue("return_app")); app != "" {
		vals.Set("app", app)
	}
	if kind := strings.TrimSpace(r.FormValue("return_kind")); kind != "" {
		vals.Set("kind", kind)
	}
	if q := strings.TrimSpace(r.FormValue("return_q")); q != "" {
		vals.Set("q", q)
	}
	if r.FormValue("return_all") == "1" {
		vals.Set("all", "1")
	}
	if msg != "" {
		vals.Set("msg", msg)
	}
	if encoded := vals.Encode(); encoded != "" {
		return "/admin?" + encoded
	}
	return "/admin"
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
	_ = r.ParseForm()
	token, ok := model.NormalizeToken(r.PathValue("token"))
	if !ok {
		http.Redirect(w, r, adminRedirectURL(r, "无效的产物 Token"), http.StatusSeeOther)
		return
	}
	var reclaimed int64
	if err := s.store.Revoke(r.Context(), token, s.now()); err == nil {
		dir := s.artifactDir(token)
		reclaimed = dirSize(dir)
		_ = os.RemoveAll(dir)
	}
	http.Redirect(w, r, adminRedirectURL(r, fmt.Sprintf("已撤销产物并清理文件（释放 %s）", formatBytes(reclaimed))), http.StatusSeeOther)
}

func (s *Server) handleAdminRevokeBatch(w http.ResponseWriter, r *http.Request) {
	if !s.isAdminSession(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Redirect(w, r, adminRedirectURL(r, "请求表单无效"), http.StatusSeeOther)
		return
	}
	tokens := r.Form["tokens"]
	if len(tokens) == 0 {
		http.Redirect(w, r, adminRedirectURL(r, "请先勾选需要清理的产物"), http.StatusSeeOther)
		return
	}
	revoked, reclaimed, _ := s.RevokeBatch(r.Context(), tokens)
	http.Redirect(w, r, adminRedirectURL(r, fmt.Sprintf("已批量撤销 %d 个产物（释放 %s）", revoked, formatBytes(reclaimed))), http.StatusSeeOther)
}

func (s *Server) handleAdminPrune(w http.ResponseWriter, r *http.Request) {
	if !s.isAdminSession(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Redirect(w, r, adminRedirectURL(r, "请求表单无效"), http.StatusSeeOther)
		return
	}
	appSlug := strings.TrimSpace(r.FormValue("app"))
	keep, err := strconv.Atoi(strings.TrimSpace(r.FormValue("keep")))
	if err != nil || keep < 1 || keep > 100 {
		http.Redirect(w, r, adminRedirectURL(r, "保留数量必须为 1–100 的整数"), http.StatusSeeOther)
		return
	}
	revoked, reclaimed, err := s.PruneOldReleases(r.Context(), appSlug, keep)
	if err != nil {
		http.Redirect(w, r, adminRedirectURL(r, "按保留策略清理失败"), http.StatusSeeOther)
		return
	}
	scope := "全部应用"
	if appSlug != "" {
		scope = appSlug
	}
	if revoked == 0 {
		http.Redirect(w, r, adminRedirectURL(r, fmt.Sprintf("%s 各平台当前均未超过 %d 个版本，无需清理", scope, keep)), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, adminRedirectURL(r, fmt.Sprintf("已清理 %s 的 %d 个旧产物（每平台保留最新 %d 个，释放 %s）", scope, revoked, keep, formatBytes(reclaimed))), http.StatusSeeOther)
}

func (s *Server) handleAdminRevokeGroup(w http.ResponseWriter, r *http.Request) {
	if !s.isAdminSession(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	_ = r.ParseForm()
	token, ok := model.NormalizeToken(r.PathValue("token"))
	if !ok {
		http.Redirect(w, r, adminRedirectURL(r, "无效的发布组 Token"), http.StatusSeeOther)
		return
	}
	revokeChildren := r.FormValue("revoke_releases") == "1" || r.URL.Query().Get("revoke_releases") == "1"
	revokedChildren, reclaimed, err := s.RevokeGroupCascade(r.Context(), token, revokeChildren)
	if err != nil {
		http.Redirect(w, r, adminRedirectURL(r, "撤销发布组失败"), http.StatusSeeOther)
		return
	}
	if revokeChildren {
		http.Redirect(w, r, adminRedirectURL(r, fmt.Sprintf("已撤销发布组并连带删除 %d 个子产物（释放 %s）", revokedChildren, formatBytes(reclaimed))), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, adminRedirectURL(r, "已撤销发布组链接（保留独立子产物）"), http.StatusSeeOther)
}

func (s *Server) handleAdminGC(w http.ResponseWriter, r *http.Request) {
	if !s.isAdminSession(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	_ = r.ParseForm()
	purged, reclaimed, _ := s.RunGC(r.Context())
	http.Redirect(w, r, adminRedirectURL(r, fmt.Sprintf("磁盘 GC 完成：清理 %d 个过期/孤儿目录（释放 %s）", purged, formatBytes(reclaimed))), http.StatusSeeOther)
}

func (s *Server) handleAdminPurgeClosed(w http.ResponseWriter, r *http.Request) {
	if !s.isAdminSession(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	_ = r.ParseForm()
	filesPurged, reclaimed, delRel, delGrp, err := s.PurgeClosedRecords(r.Context())
	if err != nil {
		http.Redirect(w, r, adminRedirectURL(r, "清空失效记录失败"), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, adminRedirectURL(r, fmt.Sprintf("已清空失效历史：移除 %d 条发布记录、%d 个发布组、%d 个残留目录（释放 %s）", delRel, delGrp, filesPurged, formatBytes(reclaimed))), http.StatusSeeOther)
}
