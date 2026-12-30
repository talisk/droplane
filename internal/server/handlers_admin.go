package server

import (
	"fmt"
	"net/http"
	"net/url"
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
	OIDCEnabled       bool
	OIDCOnly          bool
	OIDCLabel         string
	UploadTokenCount  int
	SignTokenCount    int
}

func (s *Server) buildRuntimeInfo() adminRuntimeInfo {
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
	oidcLabel := ""
	if s.oidc != nil {
		oidcLabel = s.cfg.OIDC.Label()
	}
	return adminRuntimeInfo{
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
		OIDCEnabled:       s.oidc != nil,
		OIDCOnly:          s.isOIDCOnly(),
		OIDCLabel:         oidcLabel,
		UploadTokenCount:  len(s.cfg.UploadTokens),
		SignTokenCount:    len(s.cfg.SignTokens),
	}
}

func (s *Server) handleAdminIndex(w http.ResponseWriter, r *http.Request) {
	nonce := s.setAdminPageHeaders(w)
	ctx := r.Context()

	sess, authed := s.currentAdminSession(r)
	if !authed {
		errMsg := r.URL.Query().Get("err")
		oidcOnly := s.isOIDCOnly()
		if oidcOnly && errMsg == "" {
			http.Redirect(w, r, "/admin/auth/oidc/login", http.StatusFound)
			return
		}
		if !oidcOnly && s.oidc != nil && s.cfg.OIDC.AutoRedirect && errMsg == "" && r.URL.Query().Get("local") != "1" {
			http.Redirect(w, r, "/admin/auth/oidc/login", http.StatusFound)
			return
		}
		acc, accErr := s.store.GetAdminAccount(ctx)
		hasLocal := !oidcOnly && accErr == nil && acc != nil
		tokenLoginAllowed := false
		if !oidcOnly {
			tokenLoginAllowed, _ = s.isTokenLoginAllowed(ctx)
		}
		_ = s.tmpl.ExecuteTemplate(w, "admin.html", map[string]any{
			"CSPNonce":          nonce,
			"Authenticated":     false,
			"Error":             errMsg,
			"HasLocalAccount":   hasLocal,
			"LocalTOTPEnabled":  hasLocal && acc.TOTPEnabled,
			"TokenLoginAllowed": tokenLoginAllowed,
			"OIDCEnabled":       s.oidc != nil,
			"OIDCOnly":          oidcOnly,
			"OIDCLabel":         s.cfg.OIDC.Label(),
		})
		return
	}

	now := s.now()
	appFilter := strings.TrimSpace(r.URL.Query().Get("app"))
	kindFilter := model.Kind(strings.TrimSpace(r.URL.Query().Get("kind")))
	queryFilter := strings.TrimSpace(r.URL.Query().Get("q"))
	includeClosed := r.URL.Query().Get("all") == "1"

	apps, err := s.store.ListAppSummaries(ctx, now)
	if err != nil {
		http.Error(w, "无法读取项目列表", http.StatusInternalServerError)
		return
	}
	appFilterInList := false
	for _, a := range apps {
		if a.AppSlug == appFilter {
			appFilterInList = true
			break
		}
	}
	releases, err := s.store.List(ctx, store.ListFilter{
		AppSlug:       appFilter,
		Kind:          kindFilter,
		Query:         queryFilter,
		IncludeClosed: includeClosed,
		Limit:         500,
		Now:           now,
	})
	if err != nil {
		http.Error(w, "无法读取版本列表", http.StatusInternalServerError)
		return
	}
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

	groups, err := s.store.ListGroupsAt(ctx, appFilter, queryFilter, includeClosed, 100, now)
	if err != nil {
		http.Error(w, "无法读取合集列表", http.StatusInternalServerError)
		return
	}
	groupRows := make([]adminGroupRow, 0, len(groups))
	for _, g := range groups {
		isRevoked := g.RevokedAt != nil
		isExpired := !isRevoked && g.ExpiresAt != nil && !now.Before(*g.ExpiresAt)
		resp := s.buildGroupResponse(ctx, g, !includeClosed)
		activeChildren := 0
		for _, child := range resp.Releases {
			if child.IsActive(now) {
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

	st, err := s.store.Stats(ctx, now)
	if err != nil {
		http.Error(w, "无法读取存储统计", http.StatusInternalServerError)
		return
	}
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

	acc, accErr := s.store.GetAdminAccount(ctx)
	hasLocal := accErr == nil && acc != nil

	_ = s.tmpl.ExecuteTemplate(w, "admin.html", map[string]any{
		"CSPNonce":        nonce,
		"Authenticated":   true,
		"Session":         sess,
		"CSRFToken":       sess.CSRFToken,
		"HasLocalAccount": hasLocal,
		"TOTPEnabled":     hasLocal && acc.TOTPEnabled,
		"Apps":            apps,
		"Releases":        rows,
		"Groups":          groupRows,
		"Stats":           st,
		"Storage":         storage,
		"UsedBytes":       usedBytes,
		"MaxStorageBytes": s.cfg.MaxStorageBytes,
		"UsagePct":        usagePct,
		"Runtime":         s.buildRuntimeInfo(),
		"AppFilter":       appFilter,
		"AppFilterInList": appFilterInList,
		"KindFilter":      string(kindFilter),
		"QueryFilter":     queryFilter,
		"IncludeClosed":   includeClosed,
		"HasFilter":       appFilter != "" || kindFilter != "" || queryFilter != "" || includeClosed,
		"PreviewDomain":   s.cfg.PreviewDomain,
		"ZSignEnabled":    s.cfg.ZSign.Enabled(),
		"Notice":          r.URL.Query().Get("msg"),
		"Error":           r.URL.Query().Get("err"),
	})
}

func adminRedirectURL(r *http.Request, msg string) string {
	return adminRedirectURLWithParam(r, "msg", msg)
}

func adminRedirectErrURL(r *http.Request, errMsg string) string {
	return adminRedirectURLWithParam(r, "err", errMsg)
}

func adminRedirectURLWithParam(r *http.Request, key, val string) string {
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
	if val != "" {
		vals.Set(key, val)
	}
	if encoded := vals.Encode(); encoded != "" {
		return "/admin?" + encoded
	}
	return "/admin"
}

func (s *Server) handleAdminRevoke(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdminPost(w, r); !ok {
		return
	}
	token, ok := model.NormalizeToken(r.PathValue("token"))
	if !ok {
		http.Redirect(w, r, adminRedirectErrURL(r, "无效的产物 Token"), http.StatusSeeOther)
		return
	}
	outcome := s.revokeRelease(r.Context(), token, s.now())
	if !outcome.AccessRevoked {
		http.Redirect(w, r, adminRedirectErrURL(r, "撤销产物失败：数据库更新未成功，公开链接可能仍有效"), http.StatusSeeOther)
		return
	}
	if !outcome.FilesDeleted {
		http.Redirect(w, r, adminRedirectErrURL(r, "已撤销公开访问，但磁盘文件删除失败（实际释放 0 B），请稍后执行磁盘 GC 重试"), http.StatusSeeOther)
		return
	}
	if !outcome.MetadataCleared || outcome.FileError != "" {
		http.Redirect(w, r, adminRedirectErrURL(r, fmt.Sprintf("已撤销公开访问并清理文件（释放 %s），但数据库空间记录更新失败，请稍后执行磁盘 GC 重试", formatBytes(outcome.ReclaimedBytes))), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, adminRedirectURL(r, fmt.Sprintf("已撤销产物并清理文件（释放 %s）", formatBytes(outcome.ReclaimedBytes))), http.StatusSeeOther)
}

func (s *Server) handleAdminRevokeBatch(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdminPost(w, r); !ok {
		return
	}
	tokens := r.Form["tokens"]
	if len(tokens) == 0 {
		http.Redirect(w, r, adminRedirectURL(r, "请先勾选需要清理的产物"), http.StatusSeeOther)
		return
	}
	res := s.RevokeBatchDetailed(r.Context(), tokens)
	if len(res.FailedTokens) > 0 || len(res.PendingCleanup) > 0 || len(res.PendingMetadataCleanup) > 0 {
		msg := formatBatchPartialNotice("批量撤销部分完成", res)
		http.Redirect(w, r, adminRedirectErrURL(r, msg), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, adminRedirectURL(r, fmt.Sprintf("已批量撤销 %d 个产物（释放 %s）", res.Revoked, formatBytes(res.ReclaimedBytes))), http.StatusSeeOther)
}

func formatBatchPartialNotice(prefix string, res BatchRevokeResult) string {
	parts := []string{
		fmt.Sprintf("成功撤销 %d 个（文件已删 %d 个，释放 %s）", res.Revoked, res.FilesDeleted, formatBytes(res.ReclaimedBytes)),
	}
	if len(res.FailedTokens) > 0 {
		parts = append(parts, fmt.Sprintf("撤销失败 %d 个", len(res.FailedTokens)))
	}
	if len(res.PendingCleanup) > 0 {
		parts = append(parts, fmt.Sprintf("待 GC 删盘 %d 个", len(res.PendingCleanup)))
	}
	if len(res.PendingMetadataCleanup) > 0 {
		parts = append(parts, fmt.Sprintf("文件已删但空间记录待 GC 更新 %d 个", len(res.PendingMetadataCleanup)))
	}
	return prefix + "：" + strings.Join(parts, "，")
}

func (s *Server) handleAdminPrune(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdminPost(w, r); !ok {
		return
	}
	appSlug := strings.TrimSpace(r.FormValue("app"))
	keep, err := strconv.Atoi(strings.TrimSpace(r.FormValue("keep")))
	if err != nil || keep < 1 || keep > 100 {
		http.Redirect(w, r, adminRedirectErrURL(r, "保留数量必须为 1–100 的整数"), http.StatusSeeOther)
		return
	}
	res, err := s.PruneOldReleases(r.Context(), appSlug, keep)
	if err != nil {
		http.Redirect(w, r, adminRedirectErrURL(r, "按保留策略清理失败"), http.StatusSeeOther)
		return
	}
	scope := "全部应用"
	if appSlug != "" {
		scope = appSlug
	}
	if res.Revoked == 0 && len(res.FailedTokens) == 0 {
		http.Redirect(w, r, adminRedirectURL(r, fmt.Sprintf("%s 各平台当前均未超过 %d 个版本，无需清理", scope, keep)), http.StatusSeeOther)
		return
	}
	if len(res.FailedTokens) > 0 || len(res.PendingCleanup) > 0 || len(res.PendingMetadataCleanup) > 0 {
		msg := formatBatchPartialNotice(fmt.Sprintf("清理 %s 部分完成", scope), res)
		http.Redirect(w, r, adminRedirectErrURL(r, msg), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, adminRedirectURL(r, fmt.Sprintf("已清理 %s 的 %d 个旧产物（每平台保留最新 %d 个，释放 %s）", scope, res.Revoked, keep, formatBytes(res.ReclaimedBytes))), http.StatusSeeOther)
}

func (s *Server) handleAdminRevokeGroup(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdminPost(w, r); !ok {
		return
	}
	token, ok := model.NormalizeToken(r.PathValue("token"))
	if !ok {
		http.Redirect(w, r, adminRedirectErrURL(r, "无效的发布组 Token"), http.StatusSeeOther)
		return
	}
	revokeChildren := r.FormValue("revoke_releases") == "1" || r.URL.Query().Get("revoke_releases") == "1"
	childRes, err := s.RevokeGroupCascade(r.Context(), token, revokeChildren)
	if err != nil {
		http.Redirect(w, r, adminRedirectErrURL(r, "撤销发布组失败"), http.StatusSeeOther)
		return
	}
	if revokeChildren {
		if len(childRes.FailedTokens) > 0 || len(childRes.PendingCleanup) > 0 || len(childRes.PendingMetadataCleanup) > 0 {
			msg := formatBatchPartialNotice("已撤销发布组，但子产物级联清理部分失败", childRes)
			http.Redirect(w, r, adminRedirectErrURL(r, msg), http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, adminRedirectURL(r, fmt.Sprintf("已撤销发布组并连带删除 %d 个子产物（释放 %s）", childRes.Revoked, formatBytes(childRes.ReclaimedBytes))), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, adminRedirectURL(r, "已撤销发布组链接（保留独立子产物）"), http.StatusSeeOther)
}

func (s *Server) handleAdminGC(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdminPost(w, r); !ok {
		return
	}
	purged, reclaimed, err := s.RunGC(r.Context())
	if err != nil {
		http.Redirect(w, r, adminRedirectErrURL(r, "磁盘 GC 执行失败"), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, adminRedirectURL(r, fmt.Sprintf("磁盘 GC 完成：清理 %d 个过期/孤儿目录（释放 %s）", purged, formatBytes(reclaimed))), http.StatusSeeOther)
}

func (s *Server) handleAdminPurgeClosed(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdminPost(w, r); !ok {
		return
	}
	filesPurged, reclaimed, delRel, delGrp, err := s.PurgeClosedRecords(r.Context())
	if err != nil {
		http.Redirect(w, r, adminRedirectErrURL(r, "清空失效记录失败"), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, adminRedirectURL(r, fmt.Sprintf("已清空失效历史：移除 %d 条发布记录、%d 个发布组、%d 个残留目录（释放 %s）", delRel, delGrp, filesPurged, formatBytes(reclaimed))), http.StatusSeeOther)
}
