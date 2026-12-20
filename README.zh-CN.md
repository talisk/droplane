<img src="assets/icon.svg" width="64" height="64" alt="Droplane">

# Droplane

[English README](README.md)

**Droplane** 是一个 **MIT 开源协议、单二进制自托管** 的多端产物验收平台，配套 **本机统一 CLI** 与 **全局 Agent Skill**。本机任意项目构建出 **Web / Android / iOS（Ad-Hoc、TrollStore、TestFlight 三模式）** 产物后，一条命令或一句对话即可完成自动签名、公网部署，并生成不可猜测的公网验收链接与二维码，支持 TTL 自动过期清理。

核心服务端采用 **Go + 纯 Go SQLite（无 CGO）+ 内嵌前端**，常驻内存仅约 **20–40 MiB**，可在 1–2 GiB 无 Swap 的轻量 VPS 上稳定运行。

---

## 支持的五种产物模式

| 模式 | 本地输入 | 自动处理 / 签名 | 公网验收体验 |
| --- | --- | --- | --- |
| **Web 预览** (`web`) | `dist/` 等显式构建目录或 `.zip` | CLI 自动打包显式构建目录（过滤隐藏目录、密钥、证书、数据库，上传前检查已有 `.zip`），服务端基于 `os.Root` 防 Zip Slip / 软链 / 压缩炸弹安全解压，支持 SPA 回退 | 独立通配符子域名 `https://<token>.p.example.com/`（启用后主域 `/w/` 拒绝服务，彻底同源隔离）；单域名模式在 `/w/<token>/` 启用不透明源 CSP 沙箱 |
| **Android APK** (`android`) | `.apk` | 有界解析二进制 `AndroidManifest.xml`（包名、版本号、SDK 要求、像素受限图标），检测 v1/v2/v3 签名标记（可选 `apksigner` 密码学验签与发布者证书校验） | 验收页（明确区分未验签标记与已验签状态）+ 二维码 + APK 直链下载 + 微信/企微/钉钉/飞书内置浏览器跳转提示 |
| **iOS Ad-Hoc** (`ios-adhoc`) | `.xcarchive` / `.ipa` / `.app` | macOS 原生自动签名（`xcodebuild`/`codesign`），也支持服务端按需 `zsign`（MIT）重签；自动解析 `Info.plist` 与 `embedded.mobileprovision` | 一键 `itms-services://` OTA 安装、动态 `manifest.plist`、已授权测试机数量与脱敏 UDID 末四位、iOS 16+ 开发者模式引导 |
| **iOS TrollStore** (`ios-trollstore`) | `.xcarchive` / `.ipa` / `.tipa` / `.app` | 自动剥离会过期的 `embedded.mobileprovision`，保留 Entitlements 并执行 Ad-Hoc 伪签（`codesign -s -` / `ldid`），打包 `.tipa` | 主按钮 `apple-magnifier://install?url=...` 一键唤起 TrollStore 安装 + 备用直接下载 `.tipa` 手动导入 |
| **iOS TestFlight** (`ios-testflight`) | `.xcarchive` / `.ipa` / 仅元数据 | 通过 App Store Connect API（`.p8` 密钥，免密码与 2FA）调 `xcrun altool` 自动上传，并在平台登记统一验收卡 | 统一验收页与二维码，一键跳转 TestFlight 安装，与 Web/Android/Ad-Hoc/TrollStore 共用发布记录与通知 |

---

## 安全边界与生命周期治理

- **高熵不可猜测短链**：每个发布生成 128 位随机输入、26 字符小写 Base32 编码的加密随机 token（天然兼容 URL 与大小写不敏感的 DNS 子域名）。
- **零公网枚举面**：根路径 `/` 与未知路径直接 `404`；全部公网受令牌保护响应注入 `X-Robots-Tag: noindex, nofollow, noarchive`、`Referrer-Policy: no-referrer` 与 `Cache-Control: no-store`。
- **同源隔离**：配置 `DROPLANE_PREVIEW_DOMAIN` 后，Web 静态预览仅运行在独立通配符子域 `*.<preview-domain>`，主域 `/w/*` 直接返回 `404`；单域名模式下 `/w/<token>/` 注入不透明源 CSP 沙箱以隔离 `/admin`。
- **权限与项目分离**：`DROPLANE_ADMIN_TOKEN` 用于管理台、读取列表与撤销；只写 `DROPLANE_UPLOAD_TOKENS` 支持按项目限定范围（`app1+app2:secret`），不可读取详情或触发服务端重签；服务端重签需独立配置 `DROPLANE_SIGN_TOKENS`。
- **自动过期与磁盘配额**：支持 `--ttl 24h/7d/30d/never`、单项目保留上限、全局磁盘配额与定时 GC；`droplane revoke <token>` 秒级下线返回 `410 Gone` 并删除底层文件。
- **推送通知**：支持通用 JSON Webhook 与 **Bark** 推送。

---

## 快速开始

### 1. 本机安装 CLI 与全局 Agent Skill
```bash
make install         # 安装到 ~/.local/bin/droplane
make install-skill   # 安装全局 SKILL.md（自动关联 ~/.agents / ~/.claude / ~/.codex）
droplane init        # 生成私有配置 ~/.config/droplane/config.toml (0600)
droplane doctor      # 自检本机 Xcode/codesign/altool 工具链与服务端连通性
```

### 2. 启动服务端（支持多种灵活部署方式）

Droplane 不绑定单一运行形态、反代或身份提供方，可按需自由组合（完整部署矩阵见 [deploy/DEPLOYMENT.md](deploy/DEPLOYMENT.md)）：

| 维度 | 支持的部署方式 | 模板与指南 |
| --- | --- | --- |
| **运行方式** | 单文件静态二进制 + `systemd`（~15–30 MiB 内存），或 Docker / Docker Compose | [deploy/droplane.service.example](deploy/droplane.service.example)、[Dockerfile](Dockerfile)、[docker-compose.yml](docker-compose.yml) |
| **反向代理与 TLS** | Caddy（自动 HTTPS / DNS-01 通配证书）、Nginx、Cloudflare Tunnel / Tailscale Funnel / Traefik | [deploy/Caddyfile.example](deploy/Caddyfile.example)、[deploy/nginx.conf.example](deploy/nginx.conf.example) |
| **域名形态** | 通配预览子域（`*.p.example.com`，同源隔离 + 根路径 SPA），或**单域名模式**（留空 `DROPLANE_PREVIEW_DOMAIN`，自动走 `/w/<token>/`） | [deploy/env.example](deploy/env.example) |
| **`/admin` 鉴权模型** | ① 反代限制仅 VPN/Tailnet/内网访问；② 公网独立账号 + TOTP 2FA（零外部依赖）；③ 公网 OIDC 单点登录；④ **混合双通道**（内网私网 authentik SSO + 公网独立账号/2FA，无需暴露 IdP） | [deploy/oidc-authentik.md](deploy/oidc-authentik.md) |

```bash
# 方式 A：单二进制直接运行
DROPLANE_ADMIN_TOKEN="$(openssl rand -hex 24)" \
DROPLANE_BASE_URL="https://drop.example.com" \
DROPLANE_PREVIEW_DOMAIN="p.example.com" \
droplane serve

# 方式 B：Docker Compose（完整透传 Auth / OIDC / 存储配置）
cp deploy/env.example .env
# 编辑 .env 填入 DROPLANE_BASE_URL、DROPLANE_ADMIN_TOKEN 及可选 OIDC / 预览域
docker compose up -d
```

### 3. 任意项目一键发布
```bash
# Web 静态预览
droplane publish web ./dist --app my-web --ttl 7d --notes "新版首页"

# Android APK
droplane publish android ./app-release.apk --app my-app --ttl 7d

# iOS Ad-Hoc 固定测试机 OTA
droplane publish ios ./build/App.xcarchive --mode adhoc --app my-app

# iOS TrollStore 巨魔永久安装
droplane publish ios ./build/App.xcarchive --mode trollstore --app my-app

# iOS TestFlight 上传并生成统一验收卡
droplane publish ios ./build/App.xcarchive --mode testflight \
  --tf-url https://testflight.apple.com/join/XXXXXXXX --app my-app
```

---

## 管理后台独立鉴权、2FA 与 OIDC（authentik）自部署接入

`/admin` 管理台提供应用部署概览、旧产物按保留数清理、批量撤销、发布组级联删除及独立安全中心（`/admin/security`）：

- **独立账号 + TOTP 2FA**：与 API Token 解耦的本地用户名与 PBKDF2-HMAC-SHA256（60 万轮）密码；内置 RFC 6238 TOTP 扫码绑定、防重放校验与 8 个一次性备用恢复码；支持查看与强制下线其他设备会话、登录失败限流、CSRF 防护，并可关闭 `DROPLANE_ADMIN_TOKEN` 网页登录（不影响 CLI / REST API）。
- **自部署 OIDC 单点登录**：原生支持 OIDC Discovery + PKCE (`S256`) + JWKS (`RS256`/`PS256`/`ES256`) 验签与 `groups` / `email` / `subject` 白名单，可直接对接 **authentik**、Authelia、Keycloak、Pocket ID 等自托管身份提供方；回调地址为 `<DROPLANE_BASE_URL>/admin/auth/oidc/callback`。
- **离线应急恢复 CLI**：`droplane admin hash-password`、`droplane admin reset-password`、`droplane admin reset-2fa`。

完整 authentik 接入步骤与环境变量模板见 [deploy/oidc-authentik.md](deploy/oidc-authentik.md) 与 [deploy/env.example](deploy/env.example)。

---

## 协议

本项目基于 **MIT License** 开源，详见 [LICENSE](LICENSE)。
