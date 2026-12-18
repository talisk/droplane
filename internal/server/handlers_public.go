package server

import (
	"errors"
	"html/template"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/talisk/droplane/internal/artifact"
	"github.com/talisk/droplane/internal/model"
	"github.com/talisk/droplane/internal/store"
)

func setPublicPrivacyHeaders(w http.ResponseWriter) {
	w.Header().Set("X-Robots-Tag", "noindex, nofollow, noarchive")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
}

func (s *Server) lookupActiveRelease(w http.ResponseWriter, r *http.Request, rawToken string, renderHTML bool) (*model.Release, bool) {
	token, ok := model.NormalizeToken(rawToken)
	if !ok {
		http.NotFound(w, r)
		return nil, false
	}
	rel, err := s.store.Get(r.Context(), token)
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return nil, false
	}
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return nil, false
	}
	if !rel.IsActive(s.now()) {
		setPublicPrivacyHeaders(w)
		if renderHTML {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusGone)
			_ = s.tmpl.ExecuteTemplate(w, "gone.html", map[string]any{
				"Revoked": rel.RevokedAt != nil,
			})
		} else {
			http.Error(w, "release expired or revoked", http.StatusGone)
		}
		return nil, false
	}
	return rel, true
}

type groupReleaseView struct {
	Release      model.Release
	URLs         model.ReleaseURLs
	InstallHref  template.URL
	QRInstallSVG template.HTML
	IsWeb        bool
	IsAndroid    bool
	IsAdHoc      bool
	IsTroll      bool
	IsTF         bool
}

func (s *Server) makeReleaseView(rel *model.Release, includeInstallQR bool) groupReleaseView {
	urls := model.BuildURLs(rel, s.cfg.BaseURL, s.cfg.PreviewDomain)
	var qrInstallSVG string
	if includeInstallQR && urls.InstallURL != "" {
		qrInstallSVG, _ = artifact.GenerateQRSVG(urls.InstallURL)
	}
	return groupReleaseView{
		Release:      *rel,
		URLs:         urls,
		InstallHref:  template.URL(urls.InstallURL),
		QRInstallSVG: template.HTML(qrInstallSVG),
		IsWeb:        rel.Kind == model.KindWeb,
		IsAndroid:    rel.Kind == model.KindAndroid,
		IsAdHoc:      rel.Kind == model.KindIOSAdHoc,
		IsTroll:      rel.Kind == model.KindIOSTrollStore,
		IsTF:         rel.Kind == model.KindIOSTestFlight,
	}
}

func (s *Server) handleLanding(w http.ResponseWriter, r *http.Request) {
	rel, ok := s.lookupActiveRelease(w, r, r.PathValue("token"), true)
	if !ok {
		return
	}
	setPublicPrivacyHeaders(w)
	urls := model.BuildURLs(rel, s.cfg.BaseURL, s.cfg.PreviewDomain)
	qrSVG, _ := artifact.GenerateQRSVG(urls.LandingURL)
	var qrInstallSVG string
	if urls.InstallURL != "" && urls.InstallURL != urls.LandingURL {
		qrInstallSVG, _ = artifact.GenerateQRSVG(urls.InstallURL)
	}

	var (
		parentGroupURL string
		siblings       []groupReleaseView
	)
	if grp, err := s.store.FindGroupByReleaseToken(r.Context(), rel.Token, s.now()); err == nil && grp != nil {
		parentGroupURL = model.BuildGroupURLs(grp.Token, s.cfg.BaseURL).GroupURL
		now := s.now()
		for _, tok := range grp.ReleaseTokens {
			if tok == rel.Token {
				continue
			}
			sib, err := s.store.Get(r.Context(), tok)
			if err == nil && sib.IsActive(now) {
				siblings = append(siblings, s.makeReleaseView(sib, false))
			}
		}
	}

	data := map[string]any{
		"Release":        rel,
		"URLs":           urls,
		"InstallHref":    template.URL(urls.InstallURL),
		"QRSVG":          template.HTML(qrSVG),
		"QRInstallSVG":   template.HTML(qrInstallSVG),
		"ParentGroupURL": parentGroupURL,
		"Siblings":       siblings,
		"IsWeb":          rel.Kind == model.KindWeb,
		"IsAndroid":      rel.Kind == model.KindAndroid,
		"IsAdHoc":        rel.Kind == model.KindIOSAdHoc,
		"IsTroll":        rel.Kind == model.KindIOSTrollStore,
		"IsTF":           rel.Kind == model.KindIOSTestFlight,
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = s.tmpl.ExecuteTemplate(w, "landing.html", data)
}

func (s *Server) lookupActiveGroup(w http.ResponseWriter, r *http.Request, rawToken string, renderHTML bool) (*model.ReleaseGroup, []groupReleaseView, bool) {
	token, ok := model.NormalizeToken(rawToken)
	if !ok {
		http.NotFound(w, r)
		return nil, nil, false
	}
	grp, err := s.store.GetGroup(r.Context(), token)
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return nil, nil, false
	}
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return nil, nil, false
	}
	now := s.now()
	if !grp.IsActive(now) {
		setPublicPrivacyHeaders(w)
		if renderHTML {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusGone)
			_ = s.tmpl.ExecuteTemplate(w, "gone.html", map[string]any{
				"Revoked": grp.RevokedAt != nil,
			})
		} else {
			http.Error(w, "release group expired or revoked", http.StatusGone)
		}
		return nil, nil, false
	}

	var items []groupReleaseView
	for _, tok := range grp.ReleaseTokens {
		rel, err := s.store.Get(r.Context(), tok)
		if err != nil || !rel.IsActive(now) {
			continue
		}
		items = append(items, s.makeReleaseView(rel, true))
	}
	if len(items) == 0 {
		setPublicPrivacyHeaders(w)
		if renderHTML {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusGone)
			_ = s.tmpl.ExecuteTemplate(w, "gone.html", map[string]any{
				"Revoked": true,
			})
		} else {
			http.Error(w, "all releases in group expired or revoked", http.StatusGone)
		}
		return nil, nil, false
	}
	return grp, items, true
}

func (s *Server) handleGroupLanding(w http.ResponseWriter, r *http.Request) {
	grp, items, ok := s.lookupActiveGroup(w, r, r.PathValue("token"), true)
	if !ok {
		return
	}
	setPublicPrivacyHeaders(w)
	gURLs := model.BuildGroupURLs(grp.Token, s.cfg.BaseURL)
	groupQRSVG, _ := artifact.GenerateQRSVG(gURLs.GroupURL)

	var iconURL string
	for _, item := range items {
		if item.URLs.IconURL != "" {
			iconURL = item.URLs.IconURL
			break
		}
	}

	data := map[string]any{
		"Group":      grp,
		"GroupURLs":  gURLs,
		"GroupQRSVG": template.HTML(groupQRSVG),
		"IconURL":    iconURL,
		"Items":      items,
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = s.tmpl.ExecuteTemplate(w, "group.html", data)
}

func (s *Server) handleGroupQR(w http.ResponseWriter, r *http.Request) {
	raw := r.PathValue("tokenAndExt")
	var tokenPart, ext string
	switch {
	case strings.HasSuffix(raw, ".png"):
		tokenPart = strings.TrimSuffix(raw, ".png")
		ext = "png"
	case strings.HasSuffix(raw, ".svg"):
		tokenPart = strings.TrimSuffix(raw, ".svg")
		ext = "svg"
	default:
		http.NotFound(w, r)
		return
	}
	grp, _, ok := s.lookupActiveGroup(w, r, tokenPart, false)
	if !ok {
		return
	}
	target := model.BuildGroupURLs(grp.Token, s.cfg.BaseURL).GroupURL
	setPublicPrivacyHeaders(w)
	w.Header().Set("Cache-Control", "private, max-age=300")
	if ext == "svg" {
		svg, err := artifact.GenerateQRSVG(target)
		if err != nil {
			http.Error(w, "failed to render qr", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "image/svg+xml; charset=utf-8")
		_, _ = w.Write([]byte(svg))
		return
	}
	pngBytes, err := artifact.GenerateQRPNG(target, 320)
	if err != nil {
		http.Error(w, "failed to render qr", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	_, _ = w.Write(pngBytes)
}

func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request) {
	rel, ok := s.lookupActiveRelease(w, r, r.PathValue("token"), false)
	if !ok {
		return
	}
	if rel.FileName == "" || rel.Kind == model.KindWeb || rel.Kind == model.KindIOSTestFlight {
		http.NotFound(w, r)
		return
	}
	filePath := filepath.Join(s.artifactDir(rel.Token), rel.FileName)
	f, err := os.Open(filePath)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		http.NotFound(w, r)
		return
	}

	setPublicPrivacyHeaders(w)
	w.Header().Set("Content-Type", contentTypeForArtifact(rel.FileName))
	w.Header().Set("Content-Disposition", `attachment; filename="`+rel.FileName+`"`)

	// Count initial GET requests (skip HEAD and mid-file Range continuation chunks).
	if r.Method == http.MethodGet {
		rng := r.Header.Get("Range")
		if rng == "" || strings.HasPrefix(rng, "bytes=0-") {
			_ = s.store.IncrementDownload(r.Context(), rel.Token)
		}
	}
	http.ServeContent(w, r, rel.FileName, fi.ModTime(), f)
}

func (s *Server) handleManifest(w http.ResponseWriter, r *http.Request) {
	rel, ok := s.lookupActiveRelease(w, r, r.PathValue("token"), false)
	if !ok {
		return
	}
	if rel.Kind != model.KindIOSAdHoc {
		http.NotFound(w, r)
		return
	}
	urls := model.BuildURLs(rel, s.cfg.BaseURL, s.cfg.PreviewDomain)
	version := rel.Version
	if version == "" {
		version = rel.BuildNumber
	}
	data, err := artifact.GenerateManifestPlist(rel.BundleID, version, rel.AppName, urls.DownloadURL, urls.IconURL)
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	setPublicPrivacyHeaders(w)
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(data)
}

func (s *Server) handleQR(w http.ResponseWriter, r *http.Request) {
	raw := r.PathValue("tokenAndExt")
	var tokenPart, ext string
	switch {
	case strings.HasSuffix(raw, ".png"):
		tokenPart = strings.TrimSuffix(raw, ".png")
		ext = "png"
	case strings.HasSuffix(raw, ".svg"):
		tokenPart = strings.TrimSuffix(raw, ".svg")
		ext = "svg"
	default:
		http.NotFound(w, r)
		return
	}

	rel, ok := s.lookupActiveRelease(w, r, tokenPart, false)
	if !ok {
		return
	}
	urls := model.BuildURLs(rel, s.cfg.BaseURL, s.cfg.PreviewDomain)
	target := urls.LandingURL
	if r.URL.Query().Get("target") == "install" && urls.InstallURL != "" {
		target = urls.InstallURL
	}

	setPublicPrivacyHeaders(w)
	w.Header().Set("Cache-Control", "private, max-age=300")
	if ext == "svg" {
		svg, err := artifact.GenerateQRSVG(target)
		if err != nil {
			http.Error(w, "failed to render qr", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "image/svg+xml; charset=utf-8")
		_, _ = w.Write([]byte(svg))
		return
	}
	pngBytes, err := artifact.GenerateQRPNG(target, 320)
	if err != nil {
		http.Error(w, "failed to render qr", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	_, _ = w.Write(pngBytes)
}

func (s *Server) handleIcon(w http.ResponseWriter, r *http.Request) {
	rel, ok := s.lookupActiveRelease(w, r, r.PathValue("token"), false)
	if !ok {
		return
	}
	if !rel.HasIcon {
		http.NotFound(w, r)
		return
	}
	iconPath := filepath.Join(s.artifactDir(rel.Token), "icon.png")
	raw, err := os.ReadFile(iconPath)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	// Transparently normalize legacy Apple CgBI PNGs so Chromium/Android/Firefox decode them cleanly.
	if artifact.IsCgBIPNG(raw) {
		if normalized, normErr := artifact.NormalizePNG(raw); normErr == nil && len(normalized) > 0 {
			raw = normalized
		}
	}
	setPublicPrivacyHeaders(w)
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	_, _ = w.Write(raw)
}

func (s *Server) handleWebPathRedirect(w http.ResponseWriter, r *http.Request) {
	token, ok := model.NormalizeToken(r.PathValue("token"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	http.Redirect(w, r, "/w/"+token+"/", http.StatusMovedPermanently)
}

func (s *Server) handleWebPath(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	rest := "/" + strings.TrimLeft(r.PathValue("rest"), "/")
	s.serveWebPreview(w, r, token, rest)
}

func (s *Server) serveWebPreview(w http.ResponseWriter, r *http.Request, rawToken, reqPath string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	rel, ok := s.lookupActiveRelease(w, r, rawToken, true)
	if !ok {
		return
	}
	if rel.Kind != model.KindWeb {
		http.NotFound(w, r)
		return
	}

	webRoot := filepath.Join(s.artifactDir(rel.Token), "web")
	absRoot, err := filepath.Abs(webRoot)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	cleaned := path.Clean("/" + reqPath)
	relPath := strings.TrimPrefix(cleaned, "/")
	if relPath == "" {
		relPath = firstNonEmpty(rel.Meta.WebEntryFile, "index.html")
	}

	candidate := filepath.Join(absRoot, filepath.FromSlash(relPath))
	if !isWithinDir(absRoot, candidate) {
		http.NotFound(w, r)
		return
	}

	setPublicPrivacyHeaders(w)
	if fi, err := os.Stat(candidate); err == nil {
		if fi.IsDir() {
			idx := filepath.Join(candidate, "index.html")
			if idxInfo, err := os.Stat(idx); err == nil && !idxInfo.IsDir() {
				http.ServeFile(w, r, idx)
				return
			}
		} else {
			http.ServeFile(w, r, candidate)
			return
		}
	}

	// SPA fallback for client-side routes (e.g. /dashboard, /settings/profile).
	if rel.Meta.SPAFallback && !hasStaticAssetExt(relPath) {
		entry := filepath.Join(absRoot, filepath.FromSlash(firstNonEmpty(rel.Meta.WebEntryFile, "index.html")))
		if isWithinDir(absRoot, entry) {
			if fi, err := os.Stat(entry); err == nil && !fi.IsDir() {
				http.ServeFile(w, r, entry)
				return
			}
		}
	}
	http.NotFound(w, r)
}

func isWithinDir(baseDir, target string) bool {
	rel, err := filepath.Rel(baseDir, target)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func hasStaticAssetExt(p string) bool {
	ext := strings.ToLower(path.Ext(p))
	switch ext {
	case "", ".html", ".htm":
		return false
	default:
		return true
	}
}

func contentTypeForArtifact(name string) string {
	switch strings.ToLower(path.Ext(name)) {
	case ".apk":
		return "application/vnd.android.package-archive"
	case ".ipa", ".tipa":
		return "application/octet-stream"
	case ".zip":
		return "application/zip"
	default:
		return "application/octet-stream"
	}
}
