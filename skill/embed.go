package skill

import (
	"embed"
	"fmt"
)

// FS embeds the bundled Droplane Agent Skills directly into the server binary
// so any deployed instance can serve up-to-date SKILL.md files from /admin/skills
// without external repository access.
//
//go:embed droplane/SKILL.md droplane-manage/SKILL.md droplane-deploy/SKILL.md
var FS embed.FS

// Entry describes one bundled Agent Skill along with its metadata and raw Markdown content.
type Entry struct {
	Slug        string
	Title       string
	Summary     string
	Scope       string
	RequiredKey string
	InstallPath string
	FilePath    string
	Content     string
}

var definitions = []struct {
	slug        string
	title       string
	summary     string
	scope       string
	requiredKey string
}{
	{
		slug:        "droplane",
		title:       "产物构建、签名与发布",
		summary:     "构建、自动签名并发布 Web / Android APK / iOS（Ad-Hoc、TrollStore、TestFlight）与多端分流发布组，返回公网验收链接与直装二维码；未配置凭据时自动交互式引导绑定服务器。",
		scope:       "发布 Web / Android / iOS 产物 · 多端分流组 · CLI 与零安装 curl 双通道",
		requiredKey: "DROPLANE_UPLOAD_TOKENS（推荐最小权限）或 DROPLANE_ADMIN_TOKEN",
	},
	{
		slug:        "droplane-manage",
		title:       "产物盘点、撤销与磁盘维护",
		summary:     "只读盘点应用与存储占用、搜索产物与发布组、撤销单个/批量产物、发布组级联删除、按保留数清理旧版（Prune）、手动磁盘 GC 与清空失效历史（均含二次确认与部分失败回报）。",
		scope:       "列举与搜索 · 单项/批量撤销 · 组级联删除 · 保留策略清理 · 磁盘 GC",
		requiredKey: "DROPLANE_ADMIN_TOKEN（只写上传令牌无权读取或删除）",
	},
	{
		slug:        "droplane-deploy",
		title:       "服务端部署、升级与离线救援",
		summary:     "在自托管 VPS 或 Docker 主机上部署 Droplane 服务端，涵盖宿主机预检、systemd/Docker Compose、Caddy/Nginx/Tunnel 反代与通配 HTTPS、独立 2FA / OIDC（authentik）鉴权、加密备份与离线重置。单实例升级需短暂重启。",
		scope:       "服务端部署 · 反代与 TLS · 2FA / OIDC SSO · 升级与回滚 · 备份与应急恢复",
		requiredKey: "目标宿主机 SSH / Docker 权限（不依赖上传令牌）",
	},
}

// Catalog returns all bundled Agent Skills in display order.
func Catalog() []Entry {
	out := make([]Entry, 0, len(definitions))
	for _, def := range definitions {
		filePath := def.slug + "/SKILL.md"
		raw, err := FS.ReadFile(filePath)
		if err != nil {
			continue
		}
		out = append(out, Entry{
			Slug:        def.slug,
			Title:       def.title,
			Summary:     def.summary,
			Scope:       def.scope,
			RequiredKey: def.requiredKey,
			InstallPath: "~/.agents/skills/" + def.slug + "/SKILL.md",
			FilePath:    filePath,
			Content:     string(raw),
		})
	}
	return out
}

// Lookup returns a bundled Agent Skill by exact slug.
func Lookup(slug string) (Entry, bool) {
	for _, item := range Catalog() {
		if item.Slug == slug {
			return item, true
		}
	}
	return Entry{}, false
}

// MustVerify ensures all expected bundled SKILL.md files are embedded and non-empty.
func MustVerify() error {
	for _, def := range definitions {
		raw, err := FS.ReadFile(def.slug + "/SKILL.md")
		if err != nil || len(raw) == 0 {
			return fmt.Errorf("embedded skill %q missing or empty", def.slug)
		}
	}
	return nil
}
