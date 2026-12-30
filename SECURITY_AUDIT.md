# Droplane 安全自审与整改记录

**2026-12-30 复核**　[原始基线 `525b636`](https://github.com/talisk/droplane/tree/525b636dee1af5a10437afe203924837a1119d3c) 的 24 项风险（5 高、15 中、4 低）和 1 项文档勘误，在[整改提交 `3113fdc`](https://github.com/talisk/droplane/commit/3113fdc5ed9c0d3c5a01d1268943448cff56a05b) 中均有对应改动。下表列出可复查的证据与验证边界。本文仅记录仓库自审与本地回归，未对线上实例或第三方审计情况作出判断。

使用时请先确认部署的版本和[实际配置](deploy/DEPLOYMENT.md)。表中证据固定到整改提交，后半部分的[原始自审](#baseline)及其源码链接固定到审计基线。两个版本的权限说明和测试数量只适用于各自快照。

后续复核发现，v0.1.0 仍会接受旧英文示例中的管理员令牌，Compose 还可能改写未加单引号的密码哈希。当前分支已增加配置校验与回归测试。旧版本部署请先阅读[升级与密钥迁移](deploy/DEPLOYMENT.md#upgrade)。报告新问题请参阅[安全政策](SECURITY.md)。

## 整改复核

在 macOS arm64、Go 1.27.5 上用 `git archive 3113fdc` 导出到空目录，分别执行 `go mod verify`、`go vet ./...` 和 `go test -race -count=1 -json ./...`。模块校验和静态检查通过，64 个顶层测试通过，无用例跳过，未报告数据竞态。计数排除子测试和无测试文件的包。下表中 M-14、L-04、I-01 的证据来自文件核对。

| 编号 | 整改提交中的变更 | 回归测试或核对依据 |
| --- | --- | --- |
| H-01 | 配置独立预览域后主域 `/w/` 返回 404，单域名预览使用 CSP 沙箱隔离来源 | [主域、资源和 SPA 回退](https://github.com/talisk/droplane/blob/3113fdc5ed9c0d3c5a01d1268943448cff56a05b/internal/server/security_regression_test.go#L75) |
| H-02 | 普通上传令牌不能重签。该版本允许管理员或签名令牌申请重签，应用、Bundle ID 和团队白名单可选 | [授权与模拟签名器](https://github.com/talisk/droplane/blob/3113fdc5ed9c0d3c5a01d1268943448cff56a05b/internal/server/security_regression_test.go#L148)、[口令与描述文件](https://github.com/talisk/droplane/blob/3113fdc5ed9c0d3c5a01d1268943448cff56a05b/internal/signer/signer_test.go#L189)、[输出签名](https://github.com/talisk/droplane/blob/3113fdc5ed9c0d3c5a01d1268943448cff56a05b/internal/signer/signer_test.go#L522) |
| H-03 | 通过 `os.OpenRoot` 限定重打包目录，检查链接和归档结构 | [重打包](https://github.com/talisk/droplane/blob/3113fdc5ed9c0d3c5a01d1268943448cff56a05b/internal/signer/signer_test.go#L106)、[归档子目录](https://github.com/talisk/droplane/blob/3113fdc5ed9c0d3c5a01d1268943448cff56a05b/internal/signer/signer_test.go#L467) |
| H-04 | 精确匹配 OIDC 签发者、主体和组，邮箱授权要求已验证，合并 UserInfo 前核对主体 | [模拟身份提供方](https://github.com/talisk/droplane/blob/3113fdc5ed9c0d3c5a01d1268943448cff56a05b/internal/auth/auth_test.go#L285) |
| H-05 | 启动时拒绝已知占位值、过短令牌和跨角色复用 | [配置校验](https://github.com/talisk/droplane/blob/3113fdc5ed9c0d3c5a01d1268943448cff56a05b/internal/server/security_regression_test.go#L478) |
| M-01 | 支持项目范围，详情 API 限管理员，限制跨所有者建组和自动清退 | [不同项目和发布者](https://github.com/talisk/droplane/blob/3113fdc5ed9c0d3c5a01d1268943448cff56a05b/internal/server/security_regression_test.go#L549) |
| M-02 | 事务内消费二次验证挑战和一次性凭据并创建会话 | [并发验证](https://github.com/talisk/droplane/blob/3113fdc5ed9c0d3c5a01d1268943448cff56a05b/internal/server/security_regression_test.go#L660) |
| M-03 | `DROPLANE_ADMIN_OIDC_ONLY` 在服务端限制登录和本地凭据管理 | [已有本地账号与会话](https://github.com/talisk/droplane/blob/3113fdc5ed9c0d3c5a01d1268943448cff56a05b/internal/server/security_regression_test.go#L789) |
| M-04 | 账号修改与会话作废联动，重置操作检查结果 | [改密与会话](https://github.com/talisk/droplane/blob/3113fdc5ed9c0d3c5a01d1268943448cff56a05b/internal/server/security_regression_test.go#L916)、[离线重置](https://github.com/talisk/droplane/blob/3113fdc5ed9c0d3c5a01d1268943448cff56a05b/internal/cli/cli_test.go#L402) |
| M-05 | 限制可信代理，结合账号和来源限流，限制计数表容量 | [转发链与二次验证](https://github.com/talisk/droplane/blob/3113fdc5ed9c0d3c5a01d1268943448cff56a05b/internal/server/security_regression_test.go#L974)、[淘汰策略](https://github.com/talisk/droplane/blob/3113fdc5ed9c0d3c5a01d1268943448cff56a05b/internal/auth/auth_test.go#L545) |
| M-06 | 将隐式令牌绑定到服务端来源，校验远程 HTTPS 和重定向 | [CLI 换源](https://github.com/talisk/droplane/blob/3113fdc5ed9c0d3c5a01d1268943448cff56a05b/internal/cli/cli_test.go#L278)、[服务端配置](https://github.com/talisk/droplane/blob/3113fdc5ed9c0d3c5a01d1268943448cff56a05b/internal/server/security_regression_test.go#L478) |
| M-07 | 限制上传、表单和移动包解析的资源消耗 | [表单](https://github.com/talisk/droplane/blob/3113fdc5ed9c0d3c5a01d1268943448cff56a05b/internal/server/security_regression_test.go#L1054)、[Android 清单](https://github.com/talisk/droplane/blob/3113fdc5ed9c0d3c5a01d1268943448cff56a05b/internal/artifact/artifact_test.go#L544)、[IPA](https://github.com/talisk/droplane/blob/3113fdc5ed9c0d3c5a01d1268943448cff56a05b/internal/artifact/artifact_test.go#L800) |
| M-08 | 预留并结算配额，计入临时文件和孤儿文件，检查可用磁盘空间 | [并发预留](https://github.com/talisk/droplane/blob/3113fdc5ed9c0d3c5a01d1268943448cff56a05b/internal/server/security_regression_test.go#L1086)、[磁盘余量与重签上限](https://github.com/talisk/droplane/blob/3113fdc5ed9c0d3c5a01d1268943448cff56a05b/internal/server/security_regression_test.go#L1687) |
| M-09 | 垃圾回收跳过发布中的目录，同一数据目录限制单实例 | [提交前触发清理与重复启动](https://github.com/talisk/droplane/blob/3113fdc5ed9c0d3c5a01d1268943448cff56a05b/internal/server/security_regression_test.go#L1134) |
| M-10 | 分开报告撤销、文件删除及元数据更新的结果 | [删除失败](https://github.com/talisk/droplane/blob/3113fdc5ed9c0d3c5a01d1268943448cff56a05b/internal/server/security_regression_test.go#L1180)、[元数据失败](https://github.com/talisk/droplane/blob/3113fdc5ed9c0d3c5a01d1268943448cff56a05b/internal/server/security_regression_test.go#L1833)、[CLI 退出码](https://github.com/talisk/droplane/blob/3113fdc5ed9c0d3c5a01d1268943448cff56a05b/internal/cli/cli_test.go#L465) |
| M-11 | 区分签名信息与验证结果，APK 可配置 `apksigner` 和签名者指纹 | [服务端状态](https://github.com/talisk/droplane/blob/3113fdc5ed9c0d3c5a01d1268943448cff56a05b/internal/server/security_regression_test.go#L1234)、[本地 Android SDK](https://github.com/talisk/droplane/blob/3113fdc5ed9c0d3c5a01d1268943448cff56a05b/internal/artifact/artifact_test.go#L727) |
| M-12 | 校验 TestFlight 邀请链接的协议、主机和路径 | [API](https://github.com/talisk/droplane/blob/3113fdc5ed9c0d3c5a01d1268943448cff56a05b/internal/server/security_regression_test.go#L1356)、[CLI](https://github.com/talisk/droplane/blob/3113fdc5ed9c0d3c5a01d1268943448cff56a05b/internal/cli/cli_test.go#L402) |
| M-13 | 收紧自动选取目录范围，发布项目根目录需显式确认，检查已有 ZIP | [自动探测与打包](https://github.com/talisk/droplane/blob/3113fdc5ed9c0d3c5a01d1268943448cff56a05b/internal/cli/cli_test.go#L334) |
| M-14 | 默认排除构建上下文中的文件，按清单纳入构建输入 | [排除规则](https://github.com/talisk/droplane/blob/3113fdc5ed9c0d3c5a01d1268943448cff56a05b/.dockerignore)、[复制范围](https://github.com/talisk/droplane/blob/3113fdc5ed9c0d3c5a01d1268943448cff56a05b/Dockerfile) |
| M-15 | 对通知错误脱敏并限制跨源重定向 | [错误日志](https://github.com/talisk/droplane/blob/3113fdc5ed9c0d3c5a01d1268943448cff56a05b/internal/notify/webhook_test.go#L23)、[重定向](https://github.com/talisk/droplane/blob/3113fdc5ed9c0d3c5a01d1268943448cff56a05b/internal/notify/webhook_test.go#L105) |
| L-01 | 对凭链接访问的资源设置 `no-store` | [验收页、预览和二维码响应头](https://github.com/talisk/droplane/blob/3113fdc5ed9c0d3c5a01d1268943448cff56a05b/internal/server/security_regression_test.go#L1410) |
| L-02 | 加密 TOTP 种子，支持迁移旧值，默认回退到管理员令牌作为密钥 | [密钥与迁移](https://github.com/talisk/droplane/blob/3113fdc5ed9c0d3c5a01d1268943448cff56a05b/internal/server/handlers_admin_auth.go#L64)、[持久化](https://github.com/talisk/droplane/blob/3113fdc5ed9c0d3c5a01d1268943448cff56a05b/internal/server/security_regression_test.go#L660) |
| L-03 | 在支持的终端关闭密码回显，使用私有临时文件和二维码文件 | [密码输入](https://github.com/talisk/droplane/blob/3113fdc5ed9c0d3c5a01d1268943448cff56a05b/internal/cli/admin_cmd.go#L51)、[二维码权限](https://github.com/talisk/droplane/blob/3113fdc5ed9c0d3c5a01d1268943448cff56a05b/internal/cli/cli_test.go#L465) |
| L-04 | 固定 CI Actions 提交和基础镜像摘要，限制 CI 权限，加入依赖与密钥扫描 | [CI 工作流](https://github.com/talisk/droplane/blob/3113fdc5ed9c0d3c5a01d1268943448cff56a05b/.github/workflows/ci.yml)、[基础镜像](https://github.com/talisk/droplane/blob/3113fdc5ed9c0d3c5a01d1268943448cff56a05b/Dockerfile) |
| I-01 | 更正为 128 位随机输入，编码为 26 个小写 Base32 字符 | [生成函数](https://github.com/talisk/droplane/blob/3113fdc5ed9c0d3c5a01d1268943448cff56a05b/internal/model/release.go#L251)、[中文](https://github.com/talisk/droplane/blob/3113fdc5ed9c0d3c5a01d1268943448cff56a05b/README.zh-CN.md#L27)和[英文](https://github.com/talisk/droplane/blob/3113fdc5ed9c0d3c5a01d1268943448cff56a05b/README.md#L26)说明 |

### 上线前仍需验证

- **入口与权限**　在真实代理链上确认主域与预览域隔离、缓存策略及来源地址。复核管理台登录方式、身份提供方准入和项目令牌范围。曾使用公开示例值的实例应轮换密钥、撤销旧会话并核查访问记录。
- **签名与安装**　H-02 使用模拟签名器和临时证书，未验证真实签名环境、证书保管、构建来源或设备安装。按需开启重签并限制授权。上传包的签名信息本身不能证明发布者可信。
- **存储与恢复**　小配额和并发测试未覆盖生产负载、异常断电或灾难恢复。TOTP 字段加密不能保护整份数据库和产物。将独立的 `DROPLANE_DATA_ENCRYPTION_KEY` 与加密备份分开保管，恢复时确认密钥能解密该备份中的种子。
- **构建与运行环境**　复核实际构建上下文、缓存、CI 运行记录和通知接收方。本次复跑未构建镜像、检查真实日志或更新漏洞扫描结果。

---

<a id="baseline"></a>

## 2026-12-20 原始自审

> 以下结论、权限表、复验建议和本地检查结果仅描述 `525b636`，当时尚未实施整改。

### 结论

**优先处理 Web 预览与管理台的同源问题。** 即使配置了通配预览域，主域仍能直接提供上传的网页。如果管理员在已登录的浏览器里通过主域打开不可信预览，网页脚本就与管理台处于同一安全边界。仅配置子域、启用双因素认证或隐藏管理入口，都无法单独消除这个风险。

共记录 **5 项高风险、15 项中风险、4 项低风险**，另有 1 项文档勘误。评级按各项所列前提成立时的影响评估。下表列出需要优先核对的五种场景。未检查线上环境，无法据此判断某一实例是否受影响或是否发生过安全事件。

| 优先核对的场景 | 可能影响 | 当前可采取的防护 |
| --- | --- | --- |
| H-01 管理员会查看他人发布的 Web 预览 | 管理台数据与操作权限 | 在主域阻止直接提供预览内容，使用独立预览域。过渡期分开使用管理与验收浏览器配置文件 |
| H-02 多个发布者共用服务端签名材料 | 签名身份被用于未经批准的构建 | 在授权分离前停用服务端重签，将签名放在受控构建环境 |
| H-03 开发机或 CI 重打包外部 iOS 归档 | 工作目录之外的文件完整性 | 只处理有可信来源的包，外部归档交给无长期凭据的隔离任务 |
| H-04 OIDC 用用户名、邮箱或补充声明授予管理员权限 | 非预期身份取得管理会话 | 在身份提供方限制应用访问，核对本地白名单的实际匹配规则 |
| H-05 直接沿用环境模板中的管理员令牌 | 完整管理 API 权限 | 核对实际密钥来源。若曾使用示例值，立即轮换并撤销旧会话 |

以上是建议，未对任何实例执行。若只接受同一可信团队的构建、未配置重签或未启用 OIDC，应分别调整相应风险的处理优先级。

### 范围与判定方法

基线共包含 64 个受版本控制的文件。本次审计重点覆盖 37 个 Go 文件（含 7 个测试文件）、6 个 HTML 模板、模块清单、命令行发布流程、随仓库分发的 Agent Skill、CI 及 Docker、systemd、Caddy、Nginx 示例。另检查了当前分支可达的 15 个提交中的密钥特征。

- **审计对象**包括管理员会话、自动化令牌、OIDC 身份、签名材料、发布链接、产物、SQLite 状态及构建机文件。假设管理员、CI 上传者、持有验收链接的访客可以是不同的人。
- **证据**以基线源码和配置为准。文中“实测”仅指本地运行已有测试、构建、配置解析或无上传的打包检查。其余影响为依据控制流程作出的条件性判断。每项的复验标准均供后续回归使用。
- **分级**按所需权限、使用场景和潜在影响判断。高风险涉及管理权限、签名身份或本机目录边界。中风险涉及有限越权、信息披露、认证状态或可用性。低风险主要受本地权限、缓存和运维条件限制。未计算 CVSS 分数。
- **边界**限于本地仓库。未连接现网、真实身份提供方或推送服务，未使用真实签名凭据，未发布产物，未进行攻击验证、压力测试或故障注入。未审计镜像内系统包、实际反代规则、终端安装校验或第三方服务自身的安全性。

#### 权限边界核对

| 身份或凭据 | 实际能力 | 需要注意的边界 |
| --- | --- | --- |
| 持有有效发布或组链接的访客 | 浏览对应验收页、下载可用产物、读取二维码和同组导航 | 链接本身代表访问权。单个详情页可链接到其他有效成员 |
| 上传令牌 | 创建发布和组，按已知令牌查询详情，按配置请求重签 | 无全局列表、直接删除和运维权限。没有项目归属限制，详见 H-02、M-01 |
| 管理员令牌 | 上传、列举、撤销、统计、清理，按策略登录管理台 | 禁用令牌网页登录后，管理 API 权限仍在 |
| 管理台会话 | 管理发布、账号、双因素认证和会话 | 写操作要求会话与 CSRF 校验。REST API 单独检查请求头令牌 |

依据为[路由与令牌判断](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/server.go#L348-L492)、[管理台写操作校验](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/handlers_admin_auth.go#L230-L250)、[详情页关联](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/handlers_public.go#L98-L114)及[授权边界测试](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/server_test.go#L136-L180)。

### 高风险

#### H-01 主域仍可运行上传的 Web 预览脚本

[链接生成](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/model/release.go#L188-L199)在配置预览域后会优先生成子域 URL，但[主域路由](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/server.go#L357-L368)始终注册 `/w/{token}/`。[主域请求由常规路由处理](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/server.go#L415-L429)，该入口[直接提供上传的 HTML、脚本和 SPA 回退内容](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/handlers_public.go#L392-L465)。[Caddy](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/deploy/Caddyfile.example#L9-L23) 和 [Nginx](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/deploy/nginx.conf.example#L37-L53) 主站示例均转发此路径。

浏览器按协议、主机和端口判定[同源关系](https://developer.mozilla.org/en-US/docs/Web/Security/Defenses/Same-origin_policy)。管理员通过该主域入口打开不可信内容后，同源脚本可能读取管理页数据并以现有会话提交表单。[会话 Cookie 的路径和 HttpOnly 属性](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/handlers_admin_auth.go#L165-L173)以及[请求来源与 CSRF 校验](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/handlers_admin_auth.go#L199-L250)仍有保护作用，但无法隔离同源脚本。此结论不意味着脚本能直接读出 HttpOnly Cookie 或管理员 API 令牌。

**建议与复验**　启用独立预览域后，主域预览入口应拒绝请求或只跳转至受控子域。单域名部署应限制为可信内容，或将管理台迁往独立源。验证主域下的首页、资源、SPA 回退均不直接返回上传内容，并保留[现有的反方向隔离测试](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/server_test.go#L247-L271)。

#### H-02 上传权限同时授予了服务端重签能力

[创建发布](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/handlers_api.go#L55-L71)只检查上传权限。服务器配置了证书、描述文件和可用的签名工具时，[iOS Ad-Hoc 分支](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/handlers_api.go#L392-L425)会在解析包元数据前调用签名工具，没有独立授权、应用或团队范围校验。普通上传者因此能请求使用服务端签名身份。最终能否签名并安装仍受工具、证书、描述文件和设备约束，没有证据表明私钥已被导出。

[签名封装](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/signer/zsign.go#L46-L73)还把非空证书口令放入进程参数，且只对失败输出做原文替换。能查看该进程参数的本机主体可能看到口令。

**建议与复验**　拆分上传与签名权限，将签名任务隔离，按项目、团队、真实包标识和批准来源校验输入，限制子进程环境及输出。使用模拟签名器验证普通令牌和不匹配的包不会启动签名，获准任务可追溯且参数、日志及响应中均无口令。

#### H-03 本地 iOS 重打包未约束符号链接的实际落点

[本机 Ad-Hoc 重签](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/signer/ios_mac.go#L104-L115)和[需要重打包的 TrollStore 流程](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/signer/ios_mac.go#L158-L193)共用[归档展开及复制逻辑](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/signer/ios_mac.go#L490-L636)。解压时校验了路径字符串，但会按包内内容创建符号链接，后续创建目录、打开文件和写入描述文件时没有统一限制真实目标。处理不可信归档时，工作目录以外、当前用户有权写入的文件可能被修改。此处还缺少展开总量和成员数上限。

风险限于实际展开或复制包的本地流程。仅解析 IPA 元数据的服务端和拒绝符号链接的 Web 解压器不走这条路径。

**建议与复验**　默认拒绝链接和特殊文件。确有框架兼容需求时，使用[受目录边界约束的文件操作](https://go.dev/blog/osroot)，同时约束后续签名工具所接收的路径。以隔离目录的测试样本验证工作目录外文件保持不变、超限归档被拒绝且临时文件被清理。

#### H-04 OIDC 管理员白名单混用了身份标识与可变属性

[授权判断](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/auth/oidc.go#L293-L335)与 [UserInfo 合并](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/auth/oidc.go#L519-L580)存在三处边界差异。

- `AllowedSubjects` 对 `sub` 和 `preferred_username` 都做不区分大小写的匹配。用户名可能可编辑、回收或重名，容易与稳定主体混淆。
- 邮箱规则仅在明确收到 `email_verified=false` 时排除该邮箱。缺少验证声明时仍可命中，且邮箱及其验证状态可取自不同响应。
- UserInfo 返回非空但不同的 `sub` 时会被忽略，缺少、为空或类型不正确时却会合并其组、邮箱等信息。[OIDC Core §5.3.2](https://openid.net/specs/openid-connect-core-1_0.html#UserInfoResponse)要求先确认主体完全匹配，[§5.7](https://openid.net/specs/openid-connect-core-1_0.html#ClaimStability)说明了身份标识的稳定性要求。

只有能通过身份提供方（IdP）登录该应用，且 IdP 的属性管理或返回值满足上述条件时，才可能把管理权限授予非预期账号。白名单各项是“或”的关系，全部留空时[明确委托 IdP 授权](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/ui/templates/admin_security.html#L263-L272)。已有的 IdP 应用准入策略能缩小影响。

**建议与复验**　使用精确的 `iss` 和 `sub` 组合标识主体，只采信同一主体明确验证的邮箱。用模拟 IdP 验证同名不同主体、大小写不同主体、缺少邮箱验证、UserInfo 主体缺失或不一致均不能单独获得授权，保留合法组成员的成功用例。

#### H-05 环境模板中的公开占位值满足管理员令牌校验

[环境模板](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/deploy/env.example#L15-L19)预填了固定占位值。[Compose](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/docker-compose.yml#L27-L29)只要求它非空，[启动校验](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/config.go#L93-L103)只检查管理员令牌至少 16 字节。模板原值同时满足两者。[上传令牌解析](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/config.go#L152-L164)也缺少最小长度和与管理员令牌互异的约束。

**仅当实际部署沿用示例值时，才存在上述管理员令牌风险。** 直接启动且不提供管理员令牌会失败，[部署指南](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/deploy/DEPLOYMENT.md#L32-L41)也要求先替换。若漏改且 API 可达，公开值即具备全部管理 API 权限，即使已禁用令牌网页登录仍受影响。本次只验证了模板可解析并核对了判断条件，未检查任何实际密钥。

**建议与复验**　模板应留空或使用启动时必定拒绝的值，部署时为不同角色生成独立随机密钥。验证空值、占位符、过短值和跨角色复用都会阻止启动，错误信息不得包含原值。曾使用示例值的环境还需核查既有账号、发布和访问记录。

### 中风险

#### M-01 上传令牌的读取、分组和保留策略没有项目边界

[只写权限说明](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/README.zh-CN.md#L29-L31)与实际行为有差异。[单条发布](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/handlers_api.go#L495-L515)和[组详情](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/handlers_api.go#L757-L777)允许上传令牌按已知标识读取，未过滤关闭记录。组查询还会[包含已关闭成员的元数据](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/server.go#L501-L519)。这不会重新开放已撤销文件的公开下载，也没有授予全局列举权限。

[建组](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/handlers_api.go#L631-L730)检查成员是否有效，但未检查归属或同一项目。[详情页](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/handlers_public.go#L98-L114)回链至最新有效组，原链接展示的关联内容可能随其他发布者建组而变化。上传者还可自行指定应用标识。[自动保留策略](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/handlers_api.go#L808-L821)按[应用与类型](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/store/sqlite.go#L347-L357)清退旧版本，多团队共享时会相互影响。

**建议与复验**　按项目和操作授权，分离上传、读取与建组。用两个项目的身份验证互不读取、关联或挤占版本额度。若产品定位为单一信任域，应在发放令牌前说明其完整能力，并避免交给彼此独立的团队。

#### M-02 二次验证状态的消费与会话签发未保持原子性

[登录验证](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/handlers_admin_auth.go#L429-L460)先读取账号快照，再更新 TOTP 时间步或剩余恢复码，忽略更新错误后仍可签发会话。[持久层](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/store/auth.go#L126-L148)未检查本次是否首次消费。即使[数据库连接数限制为一条](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/store/sqlite.go#L68-L74)，多条独立语句之间仍可交错。并发或写入失败时，一次性语义可能失效。此风险需已通过第一步验证且持有有效第二因素。

[现有测试](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/server_test.go#L1034-L1065)验证了顺序拒绝旧时间步，也用同一份首因子挑战配合两种不同的有效凭据取得两次会话。该测试没有证明同一个验证码能被重复使用。[绑定确认](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/handlers_admin_auth.go#L745-L783)也未重新核对绑定时的用户名、账号版本和当前启用状态。

**建议与复验**　以事务或条件更新原子消费挑战与一次性凭据，更新失败时拒绝签发会话。绑定状态关联当前账号及会话。并发验证同一凭据只允许一次成功，持久化失败、账号变更或过期绑定均不得生效。参见 [RFC 6238 §5.2](https://www.rfc-editor.org/rfc/rfc6238.html#section-5.2)。

#### M-03 自动跳转无法强制管理台仅使用 OIDC

[部署指南中的 SSO-Only 模式](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/deploy/DEPLOYMENT.md#L62-L71)依赖自动跳转和关闭令牌网页登录。[管理首页](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/handlers_admin.go#L88-L111)仅改变导航，[密码登录分支](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/handlers_admin_auth.go#L307-L357)仍接受已有本地账号。[账号设置](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/handlers_admin_auth.go#L664-L704)允许 OIDC 会话创建或重设该账号，只有密码类会话需要验证原密码，已有 TOTP 会保留。在要求所有登录受 IdP 生命周期管理的组织中，本地凭据可能持续有效。

**建议与复验**　明确区分混合模式和强制 SSO 策略。后者应在服务端禁用本地登录及在线创建本地凭据，紧急恢复走受控离线流程。使用含历史本地账号的数据库复验两种模式，并检查策略切换后存量会话的处理结果。

#### M-04 退出、强制下线和离线重置可能误报成功

[网页退出](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/handlers_admin_auth.go#L561-L570)、[密码变更](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/handlers_admin_auth.go#L696-L704)、[会话下线](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/handlers_admin_auth.go#L869-L895)与[离线恢复](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/cli/admin_cmd.go#L101-L155)均有忽略会话删除错误的分支。若删除失败，旧会话在[原定过期时间](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/store/auth.go#L192-L205)前仍可能有效，[默认有效期为 7 天](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/config.go#L57-L60)。清除当前浏览器的 Cookie 不能撤销数据库中的其他会话。

**建议与复验**　将账号变更和会话作废作为一次提交，或按凭据版本使旧会话统一失效。模拟删除失败，界面和 CLI 必须明确报告失败或部分成功。成功重置后，旧会话应立即失效。

#### M-05 登录限流依赖代理头和单一来源地址

[来源识别](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/handlers_admin_auth.go#L53-L81)信任代理时直接选取转发链首项，未验证直连对端和地址格式。[Compose 默认启用此选项](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/docker-compose.yml#L19-L25)。若外部请求可以直达源站，或代理保留外部提供的首项，限流与会话来源记录就不可靠。[Nginx 主站示例](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/deploy/nginx.conf.example#L47-L52)已主动覆盖这两个头，可降低风险。

[二次验证](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/handlers_admin_auth.go#L400-L411)只检查 IP 限额，失败时[同时写入账号和 IP 计数](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/handlers_admin_auth.go#L446-L455)。[限流器](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/auth/ratelimit.go#L99-L111)超出容量后会清空所有记录，可能丢失有效的限制状态。

**建议与复验**　仅采信已知代理写入的规范地址，其他请求取直连地址。二次验证同时限制账号、挑战及来源，并采用有界逐项淘汰。验证不同代理拓扑、来源变化和容量饱和时，已有账号限制仍然有效。

#### M-06 凭据的发送目标与传输安全缺少统一约束

[CLI 配置](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/cli/config.go#L64-L85)和[命令行参数](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/cli/commands.go#L178-L216)允许独立覆盖服务器地址并沿用原令牌。[请求构建](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/cli/client.go#L69-L95)未要求远端使用 HTTPS，切换环境时可能向错误的目标发送凭据。项目 YAML 本身没有服务器地址字段。

[服务配置](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/config.go#L93-L135)还允许 HTTP 的 OIDC Issuer，[发现文档](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/auth/oidc.go#L338-L376)未强制各端点使用 HTTPS。[会话的 Secure 标记](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/handlers_admin_auth.go#L49-L51)取决于配置的外部 URL。非回环地址误配为明文时，认证信息及发布内容可能暴露。可信同机代理回源与公网客户端连接应分开判断。

**建议与复验**　将令牌绑定到规范化的目标源。切换源时要求匹配的凭据，阻止带密钥请求降级或重定向到未授权目标。除明确的本地开发场景外，验证外部地址、OIDC 各端点及通知目标的 HTTPS 策略。分别复验远端 HTTP 被拒、换源不继承凭据和同机回源仍可用。依据为 [Bearer 令牌传输要求](https://www.rfc-editor.org/rfc/rfc6750.html#section-5.3)和 [OIDC Discovery §3](https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata)。

#### M-07 上传与移动包解析缺少整体资源上限

[流式上传](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/handlers_api.go#L145-L218)限制单个文件和每个普通字段，却没有限制整个请求、字段数量或普通字段总内存。上传需要有效令牌。[HTTP 服务](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/cli/commands.go#L120-L124)只设置了请求头读取超时。[Nginx 示例](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/deploy/nginx.conf.example#L24-L25)有请求体上限，仍需考虑解压后的占用。

[APK 解析](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/artifact/apk.go#L46-L75)进入锁定依赖 `androidbinary v1.0.6`。本地核对了该版本的 `apk/apk.go` 第 75–88、156–200 行，资源、清单和图标条目会被完整复制进内存，图标还会被解码。IPA [限制单个文件的读取量](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/artifact/ipa.go#L195-L239)，但没有限制累计候选图标处理量。大包或并发任务可能耗尽服务进程资源，未实测其峰值。

**建议与复验**　限制总请求、字段集合、解压字节、图像像素及并发任务数，配置适应大文件的传输超时。用低配额、小样本验证超限会提前失败、临时文件被清理、正常上传保持可用。参见 [OWASP 文件上传指引](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html#upload-and-download-limits)。

#### M-08 全局配额不能约束实际磁盘峰值

[上传检查](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/handlers_api.go#L287-L299)发生在临时文件写完后，依据[活跃记录的文件大小总和](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/store/sqlite.go#L373-L405)。临时文件、图标、数据库、待回收文件均未完整计入。统计失败时部分分支仍继续，Web [展开后的复查](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/handlers_api.go#L338-L355)也未预留空间。并发提交可共用同一份剩余额度，重签后的最终大小也没有再次与配额核对。

**建议与复验**　分开管理活跃产物配额和磁盘安全余量，上传前预留、完成后结算、失败时释放。统计不可用时暂停新增。以小配额复验并发发布、重签大小变化和取消上传，不得出现超额成功或预留泄漏。

#### M-09 垃圾回收可能误删正在发布的目录

处理文件时[先创建最终产物目录](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/handlers_api.go#L301-L317)，待解析及写入结束后[才写数据库](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/handlers_api.go#L454-L464)。[垃圾回收](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/server.go#L229-L245)将数据库查无记录的目录视为孤儿并立即删除。定时任务、手动清理或配额触发的回收与上传重叠时，可能打断发布或留下文件不完整的记录。这是文件与数据库的时序问题，本次内存竞态检测没有覆盖这类交错。

**建议与复验**　在回收范围外准备文件，为发布中的记录设置明确状态，提交后再对外可见。回收需识别在途任务并复核孤儿状态。用受控同步点覆盖回收和发布交错、异常退出及重启，确认成功返回的产物始终完整。

#### M-10 撤销、删除文件和释放空间的结果可能不一致

[管理台单项撤销](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/handlers_admin.go#L237-L253)在数据库操作失败时仍显示成功。[批量撤销](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/server.go#L281-L303)跳过失败项，未检查目录是否删除就累计回收量。[持久层](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/store/sqlite.go#L294-L311)会先把记录大小置零。若数据库更新失败，链接可能仍有效。若仅文件删除失败，公开访问已被阻止，但文件仍在磁盘，后续 GC 可能重试。

**建议与复验**　分别记录访问已撤销、文件已清除和实际回收字节数，给失败项保留重试依据。模拟数据库写入与文件删除各自失败，核对界面、API、公开链接和磁盘状态一致，批量及级联操作需报告部分失败。

#### M-11 移动包的签名类型展示超出了实际验证能力

[中文说明](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/README.zh-CN.md#L17-L19)称校验 APK v1/v2/v3 签名。[实际实现](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/artifact/apk.go#L28-L50)依据[归档条目名称或尾部标记](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/artifact/apk.go#L79-L128)标为 `signed`，没有验证签名、文件完整性或发布者。[上传处理](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/handlers_api.go#L360-L385)在获得部分信息时允许解析失败的包继续发布。[现有测试实测通过](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/server_test.go#L376-L393)，表明使用占位清单和签名内容的合成包可以被接收、下载。该测试没有在设备安装。

[IPA 类型](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/artifact/ipa.go#L118-L174)由描述文件内的属性推断，[本地 Ad-Hoc 快速路径](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/signer/ios_mac.go#L56-L74)也依赖这一分类。它没有独立验证描述文件签名与实际代码签名的一致性。服务端计算的文件摘要适合核对传输内容，无法证明发布者身份。

**建议与复验**　在验收页区分“检测到签名信息”“签名有效”和“发布者符合策略”。需要强校验时采用平台验证工具，例如 [Android apksigner](https://developer.android.com/tools/apksigner)，并核对预期发布者。复验合成包、损坏包、非预期发布者及合法包的状态能明确区分。

#### M-12 TestFlight 按钮及安装二维码接受任意 HTTPS 站点

[外链校验](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/handlers_api.go#L869-L875)只要求 HTTPS 和非空主机。[安装地址](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/model/release.go#L207-L213)直接沿用该值，[单项页](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/ui/templates/landing.html#L78-L80)和[组页](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/ui/templates/group.html#L109-L111)都把它标成 TestFlight。[安装二维码](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/handlers_public.go#L338-L346)也可采用该地址。受信任的页面文案可能把测试者引向与 Apple 无关的目的地。这里的影响是客户端跳转，未发现服务端会抓取此链接。

**建议与复验**　将 TestFlight 类型限定到认可的 Apple 邀请域名和路径。确需其他目的地时另设普通外链类型并显示真实主机。对 JSON、表单、组页和二维码复验同一套目标策略。

#### M-13 CLI 自动打包可能包含构建目录之外的项目文件

[目录探测](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/cli/detect.go#L43-L63)找不到常见构建目录时，只要当前目录有 `index.html` 就会选择当前目录。[发布流程](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/cli/commands.go#L285-L313)随后递归打包。[过滤规则](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/artifact/zip.go#L202-L219)覆盖部分环境文件、版本控制目录和软链接，但未覆盖所有私有配置、密钥文件或源码。传入已有 ZIP 时跳过本地过滤，服务端的路径安全检查也不负责判定内容能否公开。

**本地实测**　在隔离的临时目录仅放入 `index.html` 和普通说明文件 `NOTES.md`。未指定路径运行 `droplane publish web --dry-run`，CLI 报告打包 2 个文件。没有使用真实项目资料，也没有上传。说明默认范围可能大于预期，不能由此推断已有数据泄露。

**建议与复验**　自动选择应限于明确的构建输出，发布项目根目录应显式确认。对目录和已有 ZIP 均提供文件清单及敏感路径检查。用上述普通文件样本复验，默认流程不应静默包含额外文件。

#### M-14 Docker 构建上下文可包含本地密钥与运行数据

[部署流程](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/deploy/DEPLOYMENT.md#L32-L41)要求先把密钥写入根目录的 `.env`。[Compose](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/docker-compose.yml#L12-L16)以仓库根目录构建，[Dockerfile](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/Dockerfile#L3-L12)在构建阶段执行 `COPY . .`，基线没有 `.dockerignore`。本地环境文件、数据、证书等可能进入构建器或缓存，远程构建及共享缓存会扩大可见范围。[最终阶段](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/Dockerfile#L14-L24)只从构建阶段复制程序，本次没有证据表明最终镜像包含这些文件。

**建议与复验**　使用最小构建文件集合和 [Docker 构建上下文排除规则](https://docs.docker.com/build/concepts/context/#dockerignore-files)。在隔离副本中用无敏感内容的标记文件验证其不进入构建上下文、缓存或镜像。仅检查 Git 忽略规则不足以完成该验证。

#### M-15 通知失败日志可能记录带密钥的 URL

[通知客户端](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/notify/webhook.go#L32-L98)和[发布组通知](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/notify/webhook.go#L111-L184)保留原始网络错误，[异步调用方](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/handlers_api.go#L843-L866)直接记录错误文本。Bark 的设备密钥可能位于路径，Webhook 也可能在路径或查询串中携带凭据。核对本机 Go 1.27.5 的 [HTTP 错误封装](https://go.dev/src/net/http/client.go)及 [URL 错误格式](https://go.dev/src/net/url/url.go)可见，部分传输失败会包含请求 URL。普通非成功 HTTP 响应分支只报告状态码。

**建议与复验**　仅记录通知通道、受控目标标识、错误类别和关联编号。核查通知正文中的发布链接是否只传给获准的接收方。用假密钥与模拟传输错误复验单项和组通知日志，确保不记录路径、查询串或完整访问链接。参见 [OWASP 日志数据排除建议](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html#data-to-exclude)。

### 低风险及文档勘误

#### L-01 公开资源的缓存周期可能超过剩余有效期

[下载](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/handlers_public.go#L258-L292)及[Web 文件](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/handlers_public.go#L440-L464)未显式限制缓存，[二维码](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/handlers_public.go#L344-L346)允许私有缓存 300 秒，[图标](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/handlers_public.go#L386-L389)允许公开缓存一天。源站会检查有效期，但[缓存可能在无需回源时复用已有响应](https://www.rfc-editor.org/rfc/rfc9111.html#section-4.2.2)。缓存的二维码不代表其目标仍可用，已下载的副本也无法由撤销操作收回。

**建议与复验**　敏感资源使用禁止存储或强制回源策略。用本地测试缓存核对过期与手动撤销后的响应，覆盖下载、预览、图标和二维码。

#### L-02 数据库及备份包含可直接使用的二次验证种子

[数据库结构](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/store/sqlite.go#L130-L140)和[写入逻辑](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/store/auth.go#L90-L107)显示 TOTP 种子原样持久化，密码和恢复码则以摘要存储。[备份示例](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/deploy/DEPLOYMENT.md#L83-L85)未说明备份文件的访问控制与加密。读取数据库或其副本会暴露种子和有效发布标识。仍需第一因素才能完成本地登录。

**建议与复验**　限制数据库、WAL 及备份访问，使用独立密钥加密备份并考虑保护种子字段。复验备份权限、恢复流程和历史副本销毁策略。

#### L-03 交互凭据和临时文件在共享设备上可能留存

[管理 CLI](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/cli/admin_cmd.go#L51-L60)在终端读取密码时未主动关闭回显。[发布命令](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/cli/commands.go#L299-L310)采用时间戳命名临时 ZIP，打包成功后才注册清理。[二维码文件](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/cli/commands.go#L479-L493)按 `0644` 请求创建。随仓库分发的 [Skill](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/skill/droplane/SKILL.md#L58-L73)允许在普通会话中回复凭据，[备用上传示例](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/skill/droplane/SKILL.md#L148-L155)复用固定临时文件名。实际影响取决于终端记录、目录权限、umask 和设备共享方式。

**建议与复验**　采用无回显输入和专用密钥通道，按任务创建私有临时目录，成功或出错均清理。复验并行任务之间的文件隔离、失败清理和二维码默认权限。

#### L-04 构建输入与 CI 权限未完全固定

[CI 工作流](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/.github/workflows/ci.yml#L8-L25)按主版本标签引用 Actions，未显式限定工作流令牌权限。[构建镜像](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/Dockerfile#L3-L15)使用可变标签。实际令牌权限仍由仓库或组织默认值决定。当前 CI 已含静态检查、竞态测试与交叉编译，尚未执行本次使用的依赖公告和密钥扫描。

**建议与复验**　按 [GitHub 安全指引](https://docs.github.com/en/actions/reference/security/secure-use#using-third-party-actions)固定受审提交，明确最小权限，记录镜像摘要和更新流程。复验只读权限下构建与测试通过，依赖及扫描结果可追溯。

#### I-01 发布标识的随机位数表述有误

[生成函数](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/model/release.go#L222-L231)读取 16 字节随机数据，再编码成 26 个 Base32 字符。随机输入为 128 位，[中文说明](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/README.zh-CN.md#L27)和[英文说明](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/README.md#L26)均写作 130 位。建议统一表述为“128 位随机输入，26 字符 Base32 编码”。此项只涉及文档准确性，不计入风险总数。

### 已有防护与验证记录

#### 可保留的防护

- [Web 解压测试](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/artifact/artifact_test.go#L83-L142)验证了越界路径、绝对路径、符号链接、展开总量超限和缺少 HTML 的拒绝逻辑。[过期测试](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/server_test.go#L273-L292)验证了源站返回 410 和后续 GC 删除文件。
- [管理台测试](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/server_test.go#L704-L714)覆盖缺失 CSRF 令牌的拒绝行为，[同源回归测试](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/server/server_test.go#L1113-L1223)覆盖来源头、默认端口及页面策略。[OIDC 测试](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/auth/auth_test.go#L251-L283)覆盖两类合法签名、错误 nonce、未签名令牌和不匹配的组。
- [查询构造](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/store/sqlite.go#L221-L271)将筛选值作为参数传递。[CLI 帮助回归测试](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/internal/cli/cli_test.go#L219-L241)验证多个入口的帮助输出不包含已配置令牌。
- [systemd 模板](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/deploy/droplane.service.example#L6-L26)采用独立用户、资源限制、私有临时目录和只读系统目录。[容器镜像](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/Dockerfile#L14-L26)使用非 root 用户，[Compose](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/docker-compose.yml#L74-L75)在宿主机上只发布到回环地址。以上属于模板特征，不能代替运行时核查。

#### 本地检查结果

本机为 macOS arm64，Go 1.27.5。检查使用临时目录、仓库原有测试及其模拟服务，未将项目源代码提交给外部扫描服务。下表列出主要复核命令，扫描工具版本为本次实际使用的版本。

| 检查 | 范围与结果 |
| --- | --- |
| `go mod verify`、`go vet ./...` | 模块校验通过，静态检查未报告问题 |
| `go test -race -count=1 -cover -json ./...` | 24 个顶层测试全部通过，无测试用例跳过，未报告数据竞态。无测试文件的包不计入用例数 |
| 语句覆盖率 | `auth` 68.8%、`artifact` 65.4%、`server` 58.7%、`cli` 50.5%、`store` 44.2%、`signer` 26.5%。这是各包的执行覆盖率，不衡量安全控制是否完备 |
| 按 [CI 构建目标](https://github.com/talisk/droplane/blob/525b636dee1af5a10437afe203924837a1119d3c/.github/workflows/ci.yml#L21-L25)交叉编译 | `CGO_ENABLED=0`，`darwin/arm64`、`linux/amd64`、`linux/arm64` 均构建成功。Linux 产物未运行 |
| `govulncheck -show version ./...` | v1.11.0，分别设置上述三个目标的 `GOOS` 和 `GOARCH`，禁用 CGO。三个目标均未报告命中 |
| `govulncheck -C ./cmd/droplane -scan module -show version,verbose` | 入口所用 16 个模块（含主模块）及标准库均未命中。两类扫描使用的 [Go 漏洞库](https://go.dev/doc/security/vuln/)更新时间均为 2026-12-16 21:59:06 UTC，后续公告不在本次结果内 |
| `gitleaks git --log-opts=HEAD --redact=100 .` | [Gitleaks](https://github.com/gitleaks/gitleaks) v8.30.1 默认规则扫描 15 个提交，未报告命中。另对历史快照检查常见私钥头和提供商令牌格式。未扫描未跟踪的私有文件、其他分支或远端密钥库 |
| `docker-compose --env-file deploy/env.example -f docker-compose.yml config --quiet` | 使用独立版 Compose 5.5.1 和示例变量，配置解析通过。未构建或启动容器 |
| `bash -n deploy/preflight.sh` | Bash 语法检查通过，未执行远程预检 |
| `droplane publish web --dry-run` | 在仅含两个普通文件的临时目录验证了 M-13 的自动选取范围 |

#### 后续复验顺序

1. 先按 H-01 至 H-05 对照实际启用的功能和信任关系，确认主域响应、签名授权、构建来源、IdP 准入及密钥初始化。
2. 重点补充跨项目权限、二次验证并发、会话失效、上传与 GC 交错、撤销失败等自动化回归测试。每项保留预期行为与实际结果。
3. 在隔离环境复核反代、缓存、构建上下文、日志与备份权限，再针对新提交和最新公告库复跑检查。关闭风险项时记录版本、证据和仍然适用的前提。
