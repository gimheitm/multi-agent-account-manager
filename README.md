# 叠号（Multi-Agent Account Manager）

[![LINUX DO](https://img.shields.io/badge/Community-LINUX%20DO-0064e0?style=flat-square)](https://linux.do/)

基于 Tauri 2 构建的跨平台（macOS / Windows / Android / iOS）AI 助手多账号隔离与快速切换工具，安装后应用名称为 **叠号**。

## 支持服务与核心特性

| 服务 | 状态 | 说明 |
| --- | --- | --- |
| **Muse · Meta** | 已启用 | 独立会话隔离、原生 Noise/Protobuf 协议通道（含富媒体回传）、邮箱识别、额度明细与额外额度同步、Space 预览 |
| **Hark** | 已启用 | 独立会话隔离、原生协议收发与系统浏览器 PKCE 免粘贴登录、邮箱识别、每日/每月双上限额度同步 |
| **Cue（`cue.im`）** | 已启用 | 原生 RPC + Socket.IO 流式协议单聊与群聊、系统浏览器 Google OAuth 免粘贴登录、每日/额外积分额度同步 |
| **外部 API / CLI Agent** | 单聊/群聊可用 | OpenAI 兼容 API 全端支持单聊与群聊；本地 CLI 工具支持桌面端单聊与混合群聊 |

- **原生级多账号隔离**：macOS 与 iOS（iOS 17+）使用独立 UUID `WKWebsiteDataStore`，Windows 使用独立 WebView2 `UserDataFolder`，Android 使用独立 WebView `MULTI_PROFILE`。
- **原生轻量单聊 & 协议直连通道（全端）**：
  - **Muse**：基于 GraphQL 网关与 `Noise_XX_25519_AESGCM_SHA256` 加密 WebSocket + Protobuf 协议直连对话与多媒体回传，受限或异常时自动回退 WebView。
  - **Hark**：基于 `/api/conversations/main`、`/api/sync/poll`、`/api/messages/send` 实现原生收发与附件抓取；支持拉起系统默认浏览器完成 Hark PKCE + Loopback OAuth 自动授权并直接写入子域 Cookie（`.hark.com`），无需手动复制粘贴 Cookie。
  - **Cue（`cue.im`）**：基于 `UserService` / `SessionService` RPC 与 Socket.IO 流式通道实现原生单聊、群聊、积分额度同步，并支持系统默认浏览器 / `ASWebAuthenticationSession` Google OAuth 与 Token / Cookie 快速接入。
  - **轻量单聊卡片（Hark / Muse 一键切换）**：支持在账号行 ⚡ 图标或「账号设置」中开启原生轻量单聊（直接对话、自动审批与交互授权卡片、Markdown 链接外链跳转、导出对话与全文搜索），释放右侧/后台 WebView 内存；遇到复杂网页操作可一键切回网页端。
- **移动端微信 / QQ 风格布局（iOS / Android）**：
  - 底部提供 **「消息」「联系人」「我的」** 三栏导航，支持右上角 `+` 快捷菜单；「联系人」采用 QQ 风格可折叠分组（我的群聊 / Muse / Hark / Cue / API·CLI 成员）与即时搜索；单聊与群聊采用全屏沉浸布局、左右对称头像与居中 5 分钟/跨日时间分段；全局同步、设置、主题、代理池管理与检查更新统一收拢于 **「我的」** 页面。
- **多账号群聊协作（全端）**：
  - 桌面端支持混编网页与协议成员，移动端（iOS / Android）通过原生协议直连与 OpenAI API 参与群聊；支持 `@成员(渠道)` 消除跨渠道同名账号歧义，并支持协议渠道多媒体附件直接展示与下载。
  - 支持 **并行讨论**、**评审流**、**A2A 接力** 三种协作模式，支持 `@成员`、`@渠道` 与 `@全体` 点名路由；按渠道自动选号时基于剩余额度智能选择并支持失败自动冷却切换。
  - 支持 **共享上下文 & 技能（Skills）**、**成员角色设定**、**沉淀本轮结论**、**新建话题**、**站点选择器适配器自定义覆盖** 等进阶编排能力；Windows WebView2 支持文件拖拽与下载接管。
- **多端端到端加密同步（四端互通）**：
  - **局域网直传扫码**：自动过滤代理 TUN / 虚拟网卡并识别真实物理局域网 IP，使用 `AES-256-GCM` 端到端加密，3 分钟或最多 3 次拉取后自动关闭；iOS / Android 支持原生相机扫码一键拉取合并，无需手动复制。
  - **可选 Cloudflare 零知识加密中转通道（默认关闭）**：跨网或开启代理不便局域网直连时可手动开启（默认接入 `https://sync.ldjx7.qzz.io`，也可自建 [`relay-worker/`](relay-worker)）；每次传输本地随机生成一次性 256-bit 密钥且仅含于二维码/同步串中，不收集用户数据，服务端仅暂存密文、无法解密，3 分钟或拉取完成后立即销毁。
  - **WebDAV 端到端加密云同步**：支持坚果云、Nextcloud、AList / OpenList、NAS 等标准 WebDAV 服务（公网强制 HTTPS，局域网内网支持 HTTP）；本地使用 `AES-256-GCM` 端到端加密后上传，加密口令不保存也不上传，支持连接测试与增量拉取合并。
  - **`.maam` 加密备份文件**：支持导出与导入账号配置、代理、时区、群聊及隔离容器 Cookie 登录态；落盘采用只增不删的增量合并，保留本地已有数据。
- **Cookie 导入登录与邮箱识别（全平台）**：
  - 在「新增账号」弹窗或「账号设置」弹窗中粘贴 **JSON 数组**、**Netscape `cookies.txt`** 或 **HTTP `Cookie:` 请求头** 即可导入对应账号的独立隔离容器（macOS / Windows / Android / iOS 均支持）。
  - 创建时导入会在打开页面前校验并写入 Cookie，直接进入已登录状态。
  - 自动从 Cookie、页面数据及 Meta 账户中心（`accountscenter.meta.com`）提取真实邮箱；若导入的 Cookie 未包含 `.meta.com` 凭据且无法读取邮箱，账号将标记为「已登录账号」并在下方展示 **「未获取到邮箱 · 手动改名」** 快捷按钮。
- **同代理防限流保活与检测频控（桌面端可配置）**：
  - 支持在 **设置** 中开启「同代理仅保活当前账号」（默认开启）：未配独立代理或共用同一代理的同平台账号仅保持当前活跃窗口，切号自动释放旧窗口；关闭即可恢复全量后台预热保活。
  - 支持自定义「后台静默保活 / 额度检测间隔」（默认 15 分钟，支持 `0–120` 分钟，设为 `0` 仅手动刷新）；手动刷新多个独立代理账号时自动间隔 1.2 秒错峰请求。
- **工具权限自动审批（全端）**：
  - 在桌面端左下角 **设置** 或移动端 **我的 → 应用设置** 中开启「自动审批权限请求」后，桌面网页保活账号与 Muse / Hark 协议通道（含单聊与群聊）都会自动识别授权请求，优先允许安全读写并严格拦截删除、注销、退出登录、支付、改密等高危操作。
- **登录态校验与状态异常恢复**：
  - 主动与被动检测登录态有效性，掉线时自动清理失效会话；识别错误页或受限页并标红「状态异常」与一键 **清理重登**，群聊与自动选号会自动跳过异常账号。
- **快捷切号、托盘、代理与深色模式**：
  - 支持 `⌘1~9` / `Ctrl+1~9` 及 `⌘↑`/`⌘↓`/`⌘[`/`⌘]` 快捷切号，全局呼出/隐藏快捷键，关闭最小化到系统托盘，随系统切换深色模式。
  - 支持每个账号独立 HTTP CONNECT / SOCKS5（含无认证与账密认证）代理及 **跨渠道路由器代理池**（支持 `{account}` 粘性会话模板、端口区间展开、批量延迟测速、状态图标指示与故障自动切换），支持 macOS / Windows / iOS，展示认证 Cookie 剩余有效期，一键复制当前账号 Cookie，并支持客户端内 GitHub Releases `SHA-256` 校验覆盖更新。

---

## 核心功能使用说明

### 1. 多账号群聊协作

1. 桌面端点击左侧栏 **「群聊」→「+ 创建群聊」**（移动端在 **「联系人 → 我的群聊 +」** 或顶部 `+` 菜单发起），勾选参与成员或通过 **「API/CLI」** 添加外部模型。
2. 在顶部工具栏可设置 **共享上下文 & 技能**、编辑成员角色、**沉淀本轮结论**、开启 **新话题** 或配置 **站点适配器**。
3. 在输入框下方选择 **并行 / 评审流 / A2A 接力** 模式，输入消息并用 `@成员`、`@渠道` 或 `全体成员` 发起协作提问。

### 2. 导入 Cookie 登录（解决 Google OAuth 无法内嵌登录）

1. **两种 Cookie 导入方式的区别（Muse · Meta）**：
   - **仅导入 `muse.ai` 的 Cookie**（如复制 `Cookie:` 请求头或仅导出 `muse.ai` 单域）：可以**正常登录使用 Muse 对话、Space 与同步额度**；但由于 `muse.ai` 页面本身不返回邮箱且缺少 `.meta.com` 凭据，**无法自动识别邮箱**（Muse 设置里点「Meta 账户」也会处于未登录状态）。此时账号会显示为「已登录账号」，可在新增时填写备注名，或点击卡片下方的 **「手动改名」** 自行命名。
   - **同时导入 `muse.ai` + `meta.com` 的 Cookie（推荐）**：不仅能正常使用 Muse，应用还会**自动从 Meta 账户中心（`accountscenter.meta.com`）识别并更新真实邮箱**，点开「Meta 账户」也会保持已登录状态。
2. **多域名 Cookie 导出方法**：推荐使用 Chrome 插件 **Get cookies.txt LOCALLY**，点击 **Export All Cookies**（或在 `muse.ai` 与 `accountscenter.meta.com` 页面分别点右上角 **Copy** 后上下拼接）得到 Netscape `cookies.txt` 或 JSON 数组后直接粘贴；应用会自动过滤，只导入当前服务允许域名（`.muse.ai`、`.meta.com` 等）的 Cookie，无需担心混入其他网站。
3. **导入操作入口**：点击服务栏右上角 **「+ 新增」**，在 **「导入 Cookie（可选）」** 中粘贴后点击 **「创建并打开」** 即可直接进入已登录状态；也可在已有账号的 **「账号设置（编辑图标）」** 中粘贴并点击 **「导入 Cookie」** 覆盖更新。

### 3. 多端加密同步（桌面端 ↔ iOS / Android）

1. **局域网直传扫码（默认）**：
   - 发送端在桌面端 **「同步」** 或移动端 **「我的 → 多端加密同步」** 点击 **「开启共享」**，会跳过本机代理 TUN/虚拟网卡并自动选择真实物理局域网 IP，生成包含口令的二维码（3 分钟或最多 3 次拉取后自动关闭）。
   - iOS / Android 端在同局域网下点击 **「扫码直接同步」** 即可完成识别、拉取、解密与增量合并（同步后自动验证 Cue 与轻量协议账号状态）；桌面端也可直接粘贴 `maam-sync://...` 同步串拉取。
2. **官网 / Cloudflare 加密中转通道（默认关闭，按需开启）**：
   - 跨网络或代理限制局域网直连时，可在发送端手动勾选 **「启用官网 / Cloudflare 加密中转通道」**（内置默认通道 `https://sync.ldjx7.qzz.io`，也可填写自建 Worker 地址）。
   - 每次同步均在本地随机生成一次性 256-bit 密钥做 `AES-256-GCM` 端到端加密，密钥仅包含在二维码/同步串 `#` 片段中且绝不上传服务端；中转服务端不收集用户数据、无法解密密文，到达有效期（3 分钟）或拉取上限后自动彻底销毁。
   - 如需自建中转服务，可在 `relay-worker/` 目录执行 `npx wrangler deploy` 部署 Cloudflare Workers + Durable Objects 实例。
3. **WebDAV 云同步**：
   - 切换至 **「WebDAV 云同步」** 标签页，填写 WebDAV 地址（如坚果云建议指定子目录 `https://dav.jianguoyun.com/dav/diehao/`）、用户名与应用密码，可先点击 **「测试连接」** 校验目录与权限。
   - 输入至少 4 位端到端加密口令（两端需一致，本地不持久化保存且不上传），点击 **「加密上传到 WebDAV」** 备份密文，或在目标设备点击 **「从 WebDAV 拉取并合并」** 完成增量同步。
4. **`.maam` 加密备份文件**：
   - 切换至 **「加密备份文件」** 标签页，设置口令即可导出/导入 `.maam` 加密包。合并时按账号、群聊、外部 Agent 增量写入，不会删除接收端原有数据。

### 4. 同代理保活与频率设置（桌面端）

1. 点击左下角 **「设置」**，可按需配置 **「同代理仅保活当前账号（防多号同 IP 限流）」**（默认开启）与 **「后台静默保活 / 额度检测间隔（分钟）」**（默认 15 分钟，支持 `5 / 15 / 30 / 仅手动(0)`）。
2. 当多个 Muse 账号共用同一代理或均走系统默认代理时，保持默认开启可避免多实例并发请求触发 IP 频控；若已为各账号分别配置独立出口代理，可关闭隔离开关以恢复全部后台预热。
3. iOS / Android 移动端每次仅单开当前账号会话，返回即关闭，无后台保活与定时轮询，无需额外配置。

### 5. 为每个账号单独配置代理（代理池 / Resin / Clash Verge）

#### 方式一：内置「路由器代理池」（推荐，支持多对多绑定与粘性路由）

1. 在对应服务列表顶部点击 **「代理池」→「+ 新建池」**，填写节点列表（支持每行一条、端口区间展开及 `{account}` 粘性会话模板）：

   ```text
   http://{account}:TOKEN@127.0.0.1:2260
   http://127.0.0.1:17891-17895
   socks5://user:pass@1.2.3.4:1080
   ```

2. 点击 **「全部测速」** 批量检测节点延迟，勾选需要绑定的账号（支持联动自动应用默认时区）并保存。
3. 叠号会为同池内账号优先分配固定出口节点（粘性路由），并在节点异常时自动故障转移切换，账号卡片图标会直观显示代理在线/离线/未配置状态。配合 [Resin](https://github.com/Resinat/Resin) 代理池网关的 `http://{account}:TOKEN@host:port` 格式即可免去手动维护多端口策略脚本。

#### 方式二：单账号绑定 Clash Verge 多端口（Windows / macOS）

1. **添加全局扩展脚本**：打开 **Clash Verge**，进入左侧 **「订阅」** 页面，找到 **「全局扩展脚本」**，右键选择 **「编辑文件」**，写入以下脚本：

   <p align="center">
     <img src="docs/screenshots/clash-verge-script.jpg" alt="Clash Verge 全局扩展脚本右键编辑" width="76%" />
   </p>

   ```js
   function main(config) {
     const count = 5;          // 代理数量可自行更改
     const startPort = 17891;  // 起始端口号可自行更改
     const allNames = (config.proxies || []).map(p => p.name);

     const accGroups = [];
     const accListeners = [];
     for (let i = 1; i <= count; i++) {
       const name = `账号${i}出口`;
       accGroups.push({ name, type: "select", proxies: [...allNames] });
       accListeners.push({
         name: `acc${i}`,
         type: "http",
         port: startPort + i - 1,
         listen: "127.0.0.1",
         proxy: name,
       });
     }

     config["proxy-groups"] = [...accGroups, ...(config["proxy-groups"] || [])];
     config.listeners = [...(config.listeners || []), ...accListeners];
     return config;
   }
   ```

2. **为每个出口分组选择节点**：保存并启用脚本后，在 Clash Verge 左侧 **「代理」** 页面会出现 `账号1出口`、`账号2出口` 等策略组，分别为每个分组选择不同的代理节点。

   <p align="center">
     <img src="docs/screenshots/clash-verge-groups.jpg" alt="Clash Verge 为每个账号策略组选择不同节点" width="76%" />
   </p>
3. **在叠号中绑定端口并测试**：打开叠号对应账号的 **「账号设置」**，在 **「HTTP CONNECT 代理」** 中填入对应本地代理地址（如 `http://127.0.0.1:17891` ～ `http://127.0.0.1:17895`，每个端口对应一个出口节点），点击 **「测试连接」** 显示成功即可；也可按需在下方搭配 **「自定义时区」**。

> **平台补充说明**：Android 由于系统机制限制，暂不支持为每个账号单独配置代理；macOS / iOS 使用 Shadowrocket（小火箭）无法按端口分流，改用支持多 `listeners` 入站的 Clash 类客户端配置逻辑基本相同。

<p align="center">
  <img src="docs/screenshots/proxy-muse1.jpg" alt="Muse1 独立代理配置" width="240" />
  <img src="docs/screenshots/proxy-muse2.jpg" alt="Muse2 独立代理配置" width="240" />
  <img src="docs/screenshots/proxy-muse3.jpg" alt="Muse3 独立代理配置" width="240" />
</p>

---

## 界面预览

### 核心功能（桌面端）

<p align="center">
  <img src="docs/screenshots/desktop-group-chat.png" alt="多账号群聊协作（A2A 接力与外部 Agent）" width="32%" />
  <img src="docs/screenshots/desktop-cookie-import.png" alt="新增账号直接导入 Cookie" width="32%" />
  <img src="docs/screenshots/desktop-auto-approve-settings.png" alt="桌面端设置与工具权限自动审批" width="32%" />
</p>

### macOS

<p align="center">
  <img src="docs/screenshots/macos-muse.png" alt="macOS Muse 多账号管理与额度同步" width="49%" />
  <img src="docs/screenshots/macos-hark.png" alt="macOS Hark 账号与双上限额度" width="49%" />
</p>

### Windows

<p align="center">
  <img src="docs/screenshots/windows-muse.png" alt="Windows Muse 多账号管理与额度同步" width="49%" />
  <img src="docs/screenshots/windows-hark.png" alt="Windows Hark 账号与双上限额度" width="49%" />
</p>

### Android

<p align="center">
  <img src="docs/screenshots/android-muse-accounts.png" alt="Android Muse 多账号与额度" width="210" />
  <img src="docs/screenshots/android-hark-accounts.png" alt="Android Hark 账号与双上限额度" width="210" />
  <img src="docs/screenshots/android-muse-chat.png" alt="Android 独立会话隔离界面" width="210" />
  <img src="docs/screenshots/android-update-modal.png" alt="Android 应用内检查更新" width="210" />
</p>

---

## 下载与安装

前往 [GitHub Releases](https://github.com/ldjx7/multi-agent-account-manager/releases) 下载对应平台安装包：

| 平台 | 下载文件 | 架构 / 系统要求 |
| --- | --- | --- |
| macOS | `account-manager-macos-universal.dmg` | Apple Silicon & Intel（macOS 14.0+） |
| Windows | `account-manager-windows-x64-setup.exe` | x64（Windows 10 / 11） |
| Android | `account-manager-android-universal-release.apk` | 通用 ABI（Android 7.0+） |
| iOS | `account-manager-ios-unsigned.ipa` | arm64 未签名安装包（iOS 17.0+，需自签） |

> `account-manager-macos-universal.app.tar.gz` 仅用于 macOS 应用内自动更新，首次安装请下载 `.dmg`。

### macOS 安装注意事项

1. **拖入应用程序目录**：打开 `account-manager-macos-universal.dmg` 后，请务必将 `叠号.app` 拖入 `/Applications`（应用程序）文件夹再启动。切勿直接在 DMG 挂载镜像中运行，否则无法写入替换，应用内自动更新将改为打开解压目录提示手动替换。
2. **提示「“叠号”已损坏，无法打开」或「无法验证开发者」**：
   - 因未购买 Apple 付费开发者证书签名与公证（Notarization），macOS Gatekeeper 会对浏览器下载的应用附加隔离属性 `com.apple.quarantine`，从而触发「已损坏」拦截提示。
   - **解决方法一（推荐，终端移除隔离属性）**：

     ```bash
     xattr -rd com.apple.quarantine /Applications/叠号.app
     ```

     若提示权限不足，可使用：

     ```bash
     sudo xattr -rd com.apple.quarantine /Applications/叠号.app
     ```

   - **解决方法二（系统设置放行）**：先点击一次「取消」，随后打开「系统设置 → 隐私与安全性」，在页面底部找到被拦截提示并点击「仍要打开」。
   - 若直接打开 `.dmg` 也提示异常，可先在终端对 `.dmg` 执行一次 `xattr -d com.apple.quarantine ~/Downloads/account-manager-macos-universal.dmg`。
3. **数据保留**：账号配置保存在 `~/Library/Application Support/com.ldjx.accountmanager/`，Web 登录态保存在系统 `WKWebsiteDataStore` 中。后续覆盖安装或应用内更新均不会丢失已登录账号。

### Windows 安装注意事项

1. **SmartScreen 安全拦截（「Windows 已保护你的电脑」）**：
   - 因安装包未使用付费 EV/OV 代码签名证书签名，首次运行 `account-manager-windows-x64-setup.exe` 时 Microsoft Defender SmartScreen 可能弹出拦截窗口。
   - 点击窗口中的 **「更多信息」**，再点击 **「仍要运行」** 即可正常安装。
2. **安全软件误报与校验**：
   - 若杀毒软件误报拦截，可在 Release 页面查看 `latest.json` 中 `platforms.windows.sha256` 的官方哈希，与本地安装包核对一致后放行：

     ```powershell
     Get-FileHash .\account-manager-windows-x64-setup.exe -Algorithm SHA256
     ```

3. **WebView2 运行时依赖**：
   - 依赖系统内置的 Microsoft Edge WebView2 Runtime。Windows 11 默认已自带；部分精简版或老旧 Windows 10 若首次打开空白或无法启动，请前往 [Microsoft Edge WebView2 官方下载页](https://developer.microsoft.com/microsoft-edge/webview2/) 安装「常青独立安装程序（x64）」。
4. **安装权限与数据保留**：
   - 如安装到受系统保护目录需通过 UAC 授权。账号配置与各账号独立 WebView2 数据目录均保存在 `%APPDATA%\com.ldjx.accountmanager\`，覆盖安装或应用内更新均不会清除已有登录状态。

### Android 安装注意事项

1. **允许安装未知来源应用**：首次安装 `.apk` 以及使用应用内更新时，系统会要求授予「允许安装未知来源应用」权限，授权后返回即可调起系统安装器覆盖更新。
2. **WebView 内核要求**：多账号隔离依赖 Android System WebView 的 `MULTI_PROFILE` 能力；如提示不支持，请在应用商店或系统更新中升级 Android System WebView（或 Chrome）。
3. **签名一致说明**：所有 Release APK 均使用固定发布密钥签名，可直接覆盖升级并完整保留多账号登录态。

### iOS 安装注意事项

1. **自签安装**：`account-manager-ios-unsigned.ipa` 为未签名构建，可使用 **Sideloadly / SideStore / AltStore** 搭配个人 Apple ID 自签安装到 iPhone（需 iOS 17.0+）。
2. **首次打开信任证书**：安装后首次打开若提示「未受信任的开发者」，请前往 **「设置 → 通用 → VPN 与设备管理」** 信任对应开发者证书（iOS 16+ 如提示开启开发者模式，前往 **「设置 → 隐私与安全性 → 开发者模式」** 打开并重启即可）。
3. **7 天续签与数据保留**：免费个人 Apple ID 签名有效期为 7 天，到期前使用同一工具和账号原位重签/续期即可保留本地账号与登录态（也可通过 SideStore 无线续签）。
4. **权限说明**：使用扫码直传同步功能时，请按系统弹窗授予「相机」与「本地网络」权限。

---

## 应用内更新与发版

- **客户端检查更新**：桌面端点击左侧栏底部「更新」按钮，移动端在 **「我的 → 检查更新」** 检查最新版本，可一键下载校验安装（iOS 跳转至发布页下载最新 IPA）；启动后也会静默检查一次并展示红点提醒。
- **维护者发布新版本**：
  1. 同步更新 `package.json`、`package-lock.json`、`src-tauri/Cargo.toml`、`src-tauri/Cargo.lock` 和 `src-tauri/tauri.conf.json` 中的应用版本号。
  2. 提交并推送 `v*` 标签（GitHub Actions 将自动编译四端安装包（macOS / Windows / Android / iOS）、生成 `latest.json` 并创建 Release）：

     ```bash
     git tag v0.3.0
     git push origin v0.3.0
     ```

---

## 本地开发

环境要求：Node.js 22+、Rust 1.85+；Android 构建需配置 Android SDK 与 NDK 26+；iOS 构建需在 macOS 上安装 Xcode。

```bash
npm ci
npm run tauri -- dev
npm run tauri -- build
bash scripts/build-ios-ipa.sh
cd relay-worker && npx wrangler deploy
```

---

## 参考与致谢

- [qybaihe/botark](https://github.com/qybaihe/botark)：参考了其原生协议直连工作台思路，用于完善 Muse（Noise + Protobuf）、Hark 原生会话收发及富媒体协议回传能力。
- [Resinat/Resin](https://github.com/Resinat/Resin)：参考了其代理池网关的粘性路由（Sticky Session）与 `{account}` 会话分流设计，用于构建叠号内置路由器代理池与故障自动转移机制。
- 本项目已加入并致谢 [LINUX DO](https://linux.do/) 开源社区，基于 [Apache-2.0](LICENSE) 协议开源。
