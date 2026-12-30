package server

import (
	"archive/zip"
	"bytes"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/talisk/droplane/skill"
)

func formatCLIDuration(d time.Duration) string {
	if d <= 0 {
		return "never"
	}
	if d%(24*time.Hour) == 0 {
		return fmt.Sprintf("%dd", int(d/(24*time.Hour)))
	}
	if d%time.Hour == 0 {
		return fmt.Sprintf("%dh", int(d/time.Hour))
	}
	if d%time.Minute == 0 {
		return fmt.Sprintf("%dm", int(d/time.Minute))
	}
	return d.String()
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func (s *Server) buildSkillBindCommand() string {
	baseURL := strings.TrimRight(strings.TrimSpace(s.cfg.BaseURL), "/")
	ttl := formatCLIDuration(s.cfg.DefaultTTL)
	return fmt.Sprintf(`mkdir -p ~/.config/droplane && chmod 700 ~/.config/droplane && \
(trap 'stty echo 2>/dev/null || true' EXIT INT TERM
  printf 'Droplane Token (上传令牌或管理员令牌): '
  stty -echo 2>/dev/null || true
  IFS= read -r T
  printf '\n'
  if [ -z "$T" ]; then echo '未输入 Token，已取消。' >&2; exit 1; fi
  umask 077
  printf 'server = "%%s"\ntoken = "%%s"\ndefault_ttl = "%%s"\n' %s "$T" %s > ~/.config/droplane/config.toml
  chmod 600 ~/.config/droplane/config.toml
  echo %s
)`,
		shellSingleQuote(baseURL), shellSingleQuote(ttl), shellSingleQuote("已绑定到 "+baseURL))
}

func buildSkillInstallBundleCommand() string {
	return `mkdir -p ~/.agents/skills && unzip -o droplane-skills.zip -d ~/.agents/skills
for s in droplane droplane-manage droplane-deploy; do
  [ -d ~/.claude/skills ] && ln -sfn ~/.agents/skills/"$s" ~/.claude/skills/"$s"
  [ -d ~/.codex/skills ] && ln -sfn ~/.agents/skills/"$s" ~/.codex/skills/"$s"
  [ -d ~/.cursor/skills ] && ln -sfn ~/.agents/skills/"$s" ~/.cursor/skills/"$s"
  [ -d ~/.gemini/config/skills ] && ln -sfn ~/.agents/skills/"$s" ~/.gemini/config/skills/"$s"
done`
}

func (s *Server) buildSkillVerifyCommand() string {
	baseURL := strings.TrimRight(strings.TrimSpace(s.cfg.BaseURL), "/")
	return fmt.Sprintf(`# 已安装 droplane CLI 时：
droplane doctor

# 零安装环境校验连通性：
curl -fsS %s`, shellSingleQuote(baseURL+"/healthz"))
}

func (s *Server) handleAdminSkillsPage(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.currentAdminSession(r)
	if !ok {
		http.Redirect(w, r, "/admin", http.StatusSeeOther)
		return
	}
	nonce := s.setAdminPageHeaders(w)

	skills := skill.Catalog()
	_ = s.tmpl.ExecuteTemplate(w, "admin_skills.html", map[string]any{
		"CSPNonce":         nonce,
		"Session":          sess,
		"CSRFToken":        sess.CSRFToken,
		"Runtime":          s.buildRuntimeInfo(),
		"Skills":           skills,
		"BindCmd":          s.buildSkillBindCommand(),
		"InstallBundleCmd": buildSkillInstallBundleCommand(),
		"VerifyCmd":        s.buildSkillVerifyCommand(),
	})
}

func (s *Server) handleAdminSkillDownload(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.currentAdminSession(r); !ok {
		http.Redirect(w, r, "/admin", http.StatusSeeOther)
		return
	}
	slug := strings.TrimSpace(r.PathValue("slug"))
	entry, found := skill.Lookup(slug)
	if !found {
		http.NotFound(w, r)
		return
	}
	setPublicPrivacyHeaders(w)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-SKILL.md"`, entry.Slug))
	_, _ = w.Write([]byte(entry.Content))
}

func (s *Server) handleAdminSkillsBundle(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.currentAdminSession(r); !ok {
		http.Redirect(w, r, "/admin", http.StatusSeeOther)
		return
	}
	skills := skill.Catalog()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	fixedMod := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, entry := range skills {
		hdr := &zip.FileHeader{
			Name:     entry.FilePath,
			Method:   zip.Deflate,
			Modified: fixedMod,
		}
		hdr.SetMode(0o644)
		fw, err := zw.CreateHeader(hdr)
		if err != nil {
			http.Error(w, "failed to build skills bundle", http.StatusInternalServerError)
			return
		}
		if _, err := fw.Write([]byte(entry.Content)); err != nil {
			http.Error(w, "failed to write skills bundle", http.StatusInternalServerError)
			return
		}
	}
	if err := zw.Close(); err != nil {
		http.Error(w, "failed to finalize skills bundle", http.StatusInternalServerError)
		return
	}

	setPublicPrivacyHeaders(w)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="droplane-skills.zip"`)
	_, _ = w.Write(buf.Bytes())
}
