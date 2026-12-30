<img src="assets/icon.svg" width="64" height="64" alt="Droplane">

# Droplane

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

[English README](README.md)

**Droplane** 是一个轻量、开源、可自托管的**测试包与预览页分发工具**。

在本地打好 **Web 静态包**、**Android APK** 或 **iOS 包**，用一条命令生成 HTTPS 链接和二维码。**持有链接的人都可以访问**。设置有效期后，链接到期即失效，后台定期清理文件。

服务端是单个 Go 二进制，内置管理台，使用 SQLite 和本地磁盘。适合小团队内部验收。一个数据目录只运行一个实例，重启会短暂中断服务。需要多节点、高可用或异地容灾的团队应先评估这些限制。部署前可查看[安全自审与整改记录](SECURITY_AUDIT.md)及[备份恢复步骤](deploy/DEPLOYMENT.md#operations)。

---

## 能发什么

- **Web 预览（`web`）**：把 `dist/`、`build/` 等目录或 `.zip` 变成可直接打开的 HTTPS 预览页（支持 SPA 路由）。
- **Android（`android`）**：上传 `.apk`，生成手机端下载页和二维码（内置微信/企微/钉钉跳转提示）。
- **iOS Ad-Hoc（`ios-adhoc`）**：macOS 自动签名导出（也支持服务端可选 `zsign`），iPhone 相机扫码即可一键 `itms-services://` 安装。
- **iOS TrollStore（`ios-trollstore`）**：自动去掉会过期的描述文件并伪签为 `.tipa`，提供一键 `apple-magnifier://` 安装按钮。
- **iOS TestFlight（`ios-testflight`）**：支持自动上传并生成统一验收页与二维码。
- **多端合集（`bundle`）**：把 Web / Android / iOS 打包成一个**万能分流二维码**（`/g/<token>`），不同手机扫码自动显示适合自己的安装按钮。

每个链接都有随机令牌。支持 `--ttl 24h`、`7d`、`30d` 或 `never`（永久有效）。首页 `/` 返回 `404`，请同时避免在代理和分析日志中记录预览域名、完整链接或二维码。

---

## 部署服务端

> **让 AI Agent 帮你部署？** 直接把 [skill/droplane-deploy/SKILL.md](skill/droplane-deploy/SKILL.md) 交给 Agent，或按下面 4 步照做即可。

### 准备条件
- 一台 Linux 服务器和一个测试设备可解析的域名（例如 `drop.example.com`）。
- 远程使用 HTTPS。团队内网或 VPN 可用私有 DNS，客户端须信任证书。仅本机回环地址可使用 HTTP。iOS Ad-Hoc OTA 需确保设备能访问并信任安装清单和包的 HTTPS 地址。
- **可选**：再配一条泛解析 `*.p.example.com`，给每个 Web 预览分配独立子域名（`https://<token>.p.example.com/`）。留空 `DROPLANE_PREVIEW_DOMAIN` 时，单域名预览 `/w/<token>/` 受 CSP 沙箱隔离。依赖 Cookie、localStorage、根路径或 ES 模块的应用建议用泛域名。
- **编译环境** *（源码构建时）*：方式 A 需要 Docker Compose；方式 B 和本机 CLI 需要 **Go `>= 1.27.5`** 与 **`make`**（Debian 12 等系统源自带的 `golang-go` 版本过旧，建议在开发机交叉编译后上传，或直接使用方式 A Docker Compose）。

需要预编译文件时，可检查 [GitHub Releases](https://github.com/talisk/droplane/releases) 是否已有目标版本。也可用 `make dist` 构建 Linux amd64、Linux arm64 和 macOS arm64 二进制，按[版本说明](deploy/DEPLOYMENT.md#releases)校验。

### 第 1 步：启动 Droplane

下面两种方式**二选一**。

#### 方式 A：Docker Compose（最省事）
```bash
git clone https://github.com/talisk/droplane.git && cd droplane
umask 077 && cp deploy/env.example .env && chmod 600 .env
```
在 `.env` 填入实际 HTTPS 域名和端口，地址中不能有子路径、参数或片段。按实际反代来源修改可信 IP。单域名部署留空预览域名，泛域名部署可填 `p.example.com`。

```ini
DROPLANE_BASE_URL=https://drop.example.com
DROPLANE_PREVIEW_DOMAIN=
DROPLANE_ADMIN_TOKEN=
DROPLANE_UPLOAD_TOKENS=
DROPLANE_DATA_ENCRYPTION_KEY=
DROPLANE_TRUST_PROXY=true
DROPLANE_TRUSTED_PROXY_CIDRS=127.0.0.1/32,172.18.0.1/32
```

**请先填入独立密钥。** 每项分别运行一次 `openssl rand -hex 24`，生成不同的 48 位十六进制串。管理员令牌必填。给上传令牌加上项目名前缀，如 `my-app:`，CI 只接收冒号后的密钥。单独保管并备份 TOTP 数据加密密钥。每个 API 令牌至少 32 个字符。Compose 的 `.env` 中，含 `$` 的值要用单引号包住整个值，包括密码哈希、OIDC 密钥、签名密码和通知地址。

**从 v0.1.0 升级** 请先看[密钥迁移与回滚步骤](deploy/DEPLOYMENT.md#upgrade)。若曾使用示例令牌，立即限制访问并轮换。关闭令牌网页登录后，管理员令牌仍能调用 API。

首次启动前可运行 `bash deploy/preflight.sh --check-env .env`。它只读检查文件，令牌网页登录等警告需在完成首次登录后复核。

启动服务（监听本机 `127.0.0.1:8090`）：
```bash
docker compose up -d --build
```

#### 方式 B：单二进制 + `systemd`
在开发机上拉取源码并交叉编译静态二进制（需 Go `>= 1.27.5` 与 `make`）：
```bash
git clone https://github.com/talisk/droplane.git && cd droplane
ARCH=amd64                      # ARM 服务器或本机 ARM 虚拟机请改为 arm64
make "build-linux-${ARCH}"

# 将二进制和配置模板上传到目标 Linux 服务器：
scp "bin/droplane-linux-${ARCH}" deploy/env.example deploy/droplane.service.example user@your-vps:/tmp/
```
登录目标服务器（`ssh user@your-vps`）安装并启动：
```bash
ARCH=amd64                      # 与上面编译上传的架构保持一致（amd64 或 arm64）
sudo useradd --system --home /var/lib/droplane --shell /usr/sbin/nologin droplane
sudo install -d -o droplane -g droplane -m 0750 /var/lib/droplane
sudo install -d -m 0755 /etc/droplane /opt/droplane/releases/v1
sudo install -m 0755 "/tmp/droplane-linux-${ARCH}" /opt/droplane/releases/v1/droplane
sudo ln -sfn /opt/droplane/releases/v1 /opt/droplane/current
sudo ln -sfn /opt/droplane/current/droplane /usr/local/bin/droplane

# 写入配置文件（0640），填好 DROPLANE_BASE_URL 与随机 Token（openssl rand -hex 24）
# 如需泛域名预览，再取消注释 DROPLANE_PREVIEW_DOMAIN 并填入自己的泛域名
sudo install -o root -g droplane -m 0640 /tmp/env.example /etc/droplane/env
sudo nano /etc/droplane/env

# 安装并启动 systemd 服务（监听 127.0.0.1:8090，本机回环反代头默认受信任）
sudo install -m 0644 /tmp/droplane.service.example /etc/systemd/system/droplane.service
rm -f "/tmp/droplane-linux-${ARCH}" /tmp/env.example /tmp/droplane.service.example
sudo systemctl daemon-reload
sudo systemctl enable --now droplane.service
```

### 第 2 步：配置 HTTPS 反向代理到 `127.0.0.1:8090`

按你服务器现有的反代任选其一：
- **Caddy**（自动签证书，最推荐）：套用 [deploy/Caddyfile.example](deploy/Caddyfile.example)。单域名模式用系统源标准 `caddy` 即可自动签发 HTTP-01 证书；若启用泛域名 `*.p.example.com`，需使用带对应 DNS-01 插件的 Caddy（通过 `xcaddy` 或 Docker 构建，详见 [deploy/DEPLOYMENT.md](deploy/DEPLOYMENT.md)）。
- **Nginx**：套用 [deploy/nginx.conf.example](deploy/nginx.conf.example)（已配好 512m 上传上限和流式转发）。
- **Cloudflare Tunnel / Tailscale Funnel / Traefik**：把 `https://drop.example.com` 转发到 `http://127.0.0.1:8090` 即可。

> **注意**：模板默认使用单域名。配置泛域名时，同时启用 `Wildcard 1/2` 和 `Wildcard 2/2`，前者在主域阻断 `/w/*`，后者转发预览子域。尽量把 `/admin` 限制在 VPN 或可信来源内，确保反代覆盖客户端传入的转发头。

### 第 3 步：验证是否部署成功
```bash
# 1. 健康检查 -> 返回 200 {"status":"ok"}
curl -fsS https://drop.example.com/healthz

# 2. 首页隔离 -> 返回 404（不暴露内容列表）
curl -s -o /dev/null -w '%{http_code}\n' https://drop.example.com/

# 3. 打开管理后台
# 浏览器访问 https://drop.example.com/admin
```

### 第 4 步：加固 `/admin` 登录
1. 用 `DROPLANE_ADMIN_TOKEN` 首次登录 `https://drop.example.com/admin`。
2. 进入 **安全与鉴权（`/admin/security`）**，创建独立账号密码并开启 TOTP 两步验证（记好 8 个备用恢复码），用另一个浏览器确认新账号能登录后，再关闭“令牌网页登录”。所有令牌登录的网页会话会立即下线，CLI 和 API 仍可使用。
3. 如果要用单点登录（authentik、Authelia、Keycloak、Pocket ID），参考 [deploy/oidc-authentik.md](deploy/oidc-authentik.md)。
4. 万一手机丢了或忘密码，直接在服务器上以 `droplane` 用户身份运行 `sudo -u droplane droplane admin reset-2fa --data-dir /var/lib/droplane` 或 `sudo -u droplane droplane admin reset-password --data-dir /var/lib/droplane --username admin` 即可解救（请勿直接用 `root` 操作以免改变 SQLite 文件属主）。

### 最常用的环境变量

| 变量名 | 必填 | 作用 |
| --- | --- | --- |
| `DROPLANE_BASE_URL` | 是 | 测试设备可访问的 HTTPS 地址，如 `https://drop.example.com` |
| `DROPLANE_ADMIN_TOKEN` | 是 | 管理员接口令牌（至少 32 位随机字符，用 `openssl rand -hex 24` 生成） |
| `DROPLANE_PREVIEW_DOMAIN` | 否 | Web 预览泛域名（如 `p.example.com`）；不填则自动用单域名 `/w/<token>/` |
| `DROPLANE_UPLOAD_TOKENS` | 否 | 只写上传令牌（逗号分隔，支持写成 `app1+app2:<密钥>` 限定项目） |
| `DROPLANE_ALLOW_TROLLSTORE` | 否 | 默认 `true`。设为 `false` 阻止新建此类发布及含它的合集，已发链接须另行撤销 |
| `DROPLANE_DEFAULT_TTL` | 否 | 默认过期时间（默认 `7d`） |
| `DROPLANE_MAX_STORAGE_GB` | 否 | 产物最大磁盘占用上限（默认 `15` GiB） |

**iOS 签名** 优先在受控构建机完成。启用服务端重签后，默认允许管理员和专用签名令牌申请使用证书。设 `DROPLANE_ZSIGN_REQUIRE_SIGN_TOKEN=true` 可将重签权限定给签名令牌。请限定项目、Bundle ID 和 Team ID，这些白名单默认可选。TrollStore 仅适用于部分系统版本，使用前请确认设备及团队政策允许。详见[签名与渠道策略](deploy/DEPLOYMENT.md#signing)。

完整配置项（OIDC、Bark/Webhook 通知、服务端 `zsign`、配额）见 [deploy/env.example](deploy/env.example)。

---

## 本机连接与日常使用

### 1. 安装 CLI 并绑定服务器
```bash
make install        # 安装本机 CLI 到 ~/.local/bin/droplane（若提示未在 PATH 中请先将其加入 PATH）
make install-skill  # 安装全套 3 个 AI Agent Skill 到 ~/.agents/skills/
droplane init       # 生成 ~/.config/droplane/config.toml (权限 0600)
```
在 `~/.config/droplane/config.toml` 里填入你的服务器地址和 Token（或者直接登录部署好的 **`/admin/skills`** 页面，一键复制绑定命令；若内网使用自建/私有 CA，可在 `config.toml` 配置 `ca_file` 或设置 `DROPLANE_CA_FILE` / `SSL_CERT_FILE`），然后自检：
```bash
droplane doctor
```

### 2. 发布与清理
```bash
# 发布单端产物
droplane publish web ./dist --app my-web --ttl 7d --notes "新版登录页"
droplane publish android ./app-release.apk --app my-app
droplane publish ios ./build/App.xcarchive --mode adhoc --app my-app
droplane publish ios ./build/App.xcarchive --mode trollstore --app my-app
droplane publish ios ./build/App.xcarchive --mode testflight --tf-url https://testflight.apple.com/join/XXXX --app my-app

# 一次发多端，生成同一个万能分流二维码
droplane publish bundle --app my-app --web ./dist --android ./app-release.apk --ios-adhoc ./build/App.xcarchive

# 查看和删除（需要管理员令牌）
droplane list --app my-app
droplane revoke <token>
droplane group revoke --revoke-releases <group-token>
droplane stats
```

`--resign-remote` 只接收已导出的 `.ipa` 文件。合集会先检查本地输入，再逐项发布。若上传失败或服务端明确拒绝建组，管理员凭据可尝试撤销本次已确认的子版本。上传或签名令牌无撤销权限。建组结果不明时会保留子版本，请按 CLI 提示私下核对后再重试。详见[失败处理](deploy/DEPLOYMENT.md#bundle-recovery)。

*（批量撤销、按保留份数清理旧包、手动磁盘 GC 也可以直接在 `/admin` 网页里点按钮完成。）*

---

## AI Agent Skills

Droplane 自带三套无状态 **Agent Skills**（适配 Claude Code、Codex、Cursor、Antigravity 等）。Skill 文件本身**不含服务器地址和密钥**，执行时自动读取本机的 `DROPLANE_SERVER` / `DROPLANE_TOKEN` 或 `~/.config/droplane/config.toml`。

| Skill | 文件 | 负责什么 | 需要什么权限 |
| --- | --- | --- | --- |
| **`droplane`** | [skill/droplane/SKILL.md](skill/droplane/SKILL.md) | 构建、签名并发布 Web / Android / iOS 包（支持 CLI 和免安装 `curl`） | `DROPLANE_UPLOAD_TOKENS`（推荐）或 `DROPLANE_ADMIN_TOKEN` |
| **`droplane-manage`** | [skill/droplane-manage/SKILL.md](skill/droplane-manage/SKILL.md) | 查列表、搜包、单个/批量删除、删发布组、保留最新 N 个、磁盘 GC、清历史 | `DROPLANE_ADMIN_TOKEN` |
| **`droplane-deploy`** | [skill/droplane-deploy/SKILL.md](skill/droplane-deploy/SKILL.md) | 服务器预检、部署、配 HTTPS/2FA/OIDC、升级、备份与离线救援 | 服务器 SSH / Docker 权限 |

**获取方式（二选一）：**
1. 源码仓安装：直接执行 `make install-skill`。
2. 从已部署的管理台获取：登录 **`/admin/skills`**，可直接下载单个 `SKILL.md`、打包下载 `droplane-skills.zip`，并复制已填好当前服务器地址的安全绑定命令。

---

## 更多文档

- [deploy/DEPLOYMENT.md](deploy/DEPLOYMENT.md) — 部署方案、版本构建与校验、升级回滚、加密备份与恢复
- [deploy/oidc-authentik.md](deploy/oidc-authentik.md) — TOTP 两步验证与 OIDC 单点登录配置（authentik / Authelia / Keycloak / Pocket ID）
- [deploy/preflight.sh](deploy/preflight.sh) — 上线前远程主机只读体检脚本
- [deploy/backup.sh](deploy/backup.sh) — SQLite 在线加密备份与临时恢复验证，产物及配置需另行备份
- [安全报告与适用边界](SECURITY.md) · [贡献与验证指南](CONTRIBUTING.md)
- [LICENSE](LICENSE) — MIT 开源协议
