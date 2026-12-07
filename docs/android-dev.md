# ShellGate Android 版完整开发文档

> 适用基线：`core/Cargo.toml` `0.4.2`（反重力 0.4.1 扩展 + 加固），分支 `android-ext`（含 `adb`、`ssh-jump`、`tcp_probe`/`dns_lookup`、`tunnel_protocol` 与 `/admin` 访问控制扩展，及 2026-12-07 加固：审计全量脱敏、三档递进监听模式、http2 看门狗、ADB mDNS 发现、三 ABI）  
> 目标：面向维护者和二次开发者的架构、协议、工具集、构建签名、测试与排障参考手册。

---

## 1. 定位与总体架构

ShellGate Android 版（`edition-android`）将一台普通**未 Root 的 Android 手机**变成可 7×24 小时通过 Cloudflare Tunnel（或局域网）远程操控的**双端运维跳板机**：

- **对本机**：提供受控 Shell、文件读写、系统状态查询及基于无障碍服务的屏幕控制；
- **对内网**：通过纯 Rust 实现的 `adb`、`ssh-jump` 和 `net-tools`，无需外部二进制即可扫描局域网、无线调试/安装安卓 TV/手机，并免 SFTP 管理 OpenWrt 路由器与 Linux 主机。

### 1.1 进程与协作架构（无 JNI 耦合设计）

项目不走传统 NDK JNI `.so` 动态库调用，而是把 Rust 与 Go 二进制直接当作 Android ELF 可执行文件打包进 `jniLibs`，由 Android 前台服务作为进程监管器（Supervisor）拉起并守护：

```text
+-------------------------------------------------------------------+
| Android App (io.shellgate.app)                                    |
|                                                                   |
|  BootReceiver ──▶ SgService (Foreground Service, specialUse)      |
|                      │  持有 WakeLock / WifiLock / MulticastLock  |
|                      │  daemon 线程退避拉起 (2s..60s)              |
|                      ▼                                            |
|               [libshellgate.so] (Rust 独立进程, PID 受监管)        |
|                 ├── HTTP /mcp (:8790) ──▶ 工具调度 + 脱敏 + 审计   |
|                 ├── HTTP /admin (:8790/admin, 拒绝 cf-ray/cf-ip)   |
|                 ├── HTTP 管理页 (127.0.0.1:8791, admin.key 鉴权)   |
|                 ├── 监督子进程 [libcloudflared.so] (PR_SET_PDEATHSIG) |
|                 └── TCP 客户端 ──▶ 127.0.0.1:<port> (读 a11y.json)  |
|                                         ▲                         |
|  MainActivity (WebView + SGApp JSBridge) ┘                        |
|  SgA11yService (AccessibilityService, 仅用户开启后监听随机回环端口) |
+-------------------------------------------------------------------+
```

**关键设计要点：**

1. **可执行文件提取**：`editions/android/app/src/main/AndroidManifest.xml` 设置 `android:extractNativeLibs="true"`，`editions/android/app/build.gradle.kts` 设置 `jniLibs.useLegacyPackaging = true`，确保安装时系统把 `libshellgate.so` 与 `libcloudflared.so` 解压到 `applicationInfo.nativeLibraryDir`。
2. **原地热重启（`reexec`）**：当用户在管理页修改配置并触发 `/api/restart` 时，`core/src/main.rs` 在 Unix 上直接 `exec()` 替换当前进程以保持 PID 不变，避免 `SgService` 误判为意外退出或打乱退避状态。
3. **子进程生命周期绑定**：`core/src/net.rs` 通过 `prctl(PR_SET_PDEATHSIG, SIGTERM)` 将 `libcloudflared.so` 绑定到 `libshellgate.so` 父进程，同时落盘 `cloudflared.pid`（记录 `PID\nEXE`），防止服务强杀后隧道孤儿进程残留。

---

## 2. 目录与模块映射

### 2.1 Android 工程目录（`editions/android/`）

| 路径 | 职责 |
|---|---|
| `editions/android/build.gradle.kts` | 根构建脚本（AGP `8.7.3`，Kotlin `2.0.21`） |
| `editions/android/app/build.gradle.kts` | 自动从 `core/Cargo.toml` 解析版本号（`versionCode = major*10000 + minor*100 + patch`）、配置签名与 `jniLibs.useLegacyPackaging` |
| `editions/android/app/src/main/AndroidManifest.xml` | 权限声明、`usesCleartextTraffic="true"`（允许 WebView 访问本地 `http://127.0.0.1`）、组件注册 |
| `editions/android/app/src/main/java/io/shellgate/app/SgService.kt` | 前台服务与 `libshellgate.so` 守护线程、锁管理、预设 `assets/preset.env` 释放 |
| `editions/android/app/src/main/java/io/shellgate/app/MainActivity.kt` | 全屏 WebView 容器、轮询等待 `admin.key`、注入 `SGApp` JS Bridge |
| `editions/android/app/src/main/java/io/shellgate/app/SgA11yService.kt` | 无障碍服务与本地回环 JSON TCP 服务端（`tree` / 手势 / 截图） |
| `editions/android/app/src/main/java/io/shellgate/app/BootReceiver.kt` | 监听 `BOOT_COMPLETED` / `MY_PACKAGE_REPLACED` 及 `Prefs` 持久化开关 |
| `editions/android/app/src/main/res/xml/sg_a11y.xml` | 无障碍能力声明（窗口内容、手势、Android 11+ 截图） |
| `editions/android/ci-emulator-test.sh` | CI 模拟器端到端回归测试脚本 |

### 2.2 Rust 核心模块（`core/`，特征集 `edition-android`）

在 `core/Cargo.toml` 中定义：

```toml
edition-android = ["admin", "adb", "ssh-jump"]
# 展开等价于: admin-lite + net-tools + admin + adb + ssh-jump
```

| 模块 | 在 Android 版中的作用 |
|---|---|
| `core/src/main.rs` | Axum HTTP 入口（`/health`、`/mcp`、`/admin`）、`SELF_CONFIG` 首启自动生成配置、`reject_tunneled` 中间件 |
| `core/src/config.rs` | 配置解析、Android 默认目录 `{home},/storage/emulated/0`、`default_admin_port() = 8791`、`tunnel_protocol` |
| `core/src/platform.rs` | Android 默认 Shell `/system/bin/sh`、进程管理、私有文件/目录权限（`0600`/`0700`） |
| `core/src/net.rs` | `cloudflared` 监管、无 `/etc/resolv.conf` 适配（`GODEBUG=netdns=cgo` + `--edge`）、`--protocol`、mDNS（LAN 模式） |
| `core/src/admin.rs` & `core/src/admin.html` | 本地管理页服务端与单页前端（含 `SGApp` 手机状态区、Cloudflare 向导、日志查看） |
| `core/src/cf.rs` | `cloudflare_setup` 工具后端：基于用户 CF API Token 自动创建 Tunnel、Ingress 路由与 CNAME |
| `core/src/android.rs` | `android_screen` / `android_act` 工具前端与 `a11y.json` TCP 客户端、危险动作识别 |
| `core/src/adb.rs` | 纯 Rust ADB 客户端（`libadb 0.9`）：Android 11+ SPAKE2 配对 / TLS 1.3 与传统 TCP `:5555` |
| `core/src/ssh.rs` | 纯 Rust SSH 客户端（`russh 0.65` + `ring`）：命令执行、免 SFTP 上传、OpenWrt 断网回滚 |
| `core/src/lan.rs` | `lan_scan`、`http_request`、`tcp_probe`、`dns_lookup` |
| `core/src/tools.rs` | MCP 工具注册分发、确认码门控 `confirm_gate`、调用前后脱敏与审计记录 |
| `core/src/redact.rs` & `policy.rs` & `audit.rs` | 输出脱敏、命令危险规则/路径策略/一次性确认码、JSONL 审计日志 |

---

## 3. 运行时环境、存储与配置机制

### 3.1 `SgService` 注入的进程环境

启动 `libshellgate.so --env-file <filesDir>/shellgate.env` 时，`SgService.kt` 固定注入以下环境变量：

| 环境变量 | 值 | 说明 |
|---|---|---|
| `HOME` | `filesDir` | 应用私有 `files/` 目录 |
| `TMPDIR` | `cacheDir` | 供 `run_script` 临时脚本与系统工具使用 |
| `SHELLGATE_STATE_DIR` | `<filesDir>/logs` | 状态与日志根目录 |
| `SHELLGATE_CLOUDFLARED` | `<nativeLibraryDir>/libcloudflared.so` | 内嵌 `cloudflared` 绝对路径 |
| `SHELLGATE_SUPERVISED` | `android` | 标识当前处于 Android 监管态 |
| `PATH` | `/system/bin:/system/xbin:/vendor/bin:...` | 确保能找到系统命令 |

### 3.2 应用私有目录布局（`<filesDir>`）

```text
files/
├── shellgate.env            # 主配置（若 APK assets/preset.env 存在则首启复制，否则自生成）
└── logs/                    # state_dir
    ├── admin.key            # 40 位 hex 本地管理页密钥（0600）
    ├── a11y.json            # 无障碍服务开启时生成 {"port":..,"secret":..,"api":..}
    ├── shellgate.log(.1)    # SgService 重定向的 stdout/stderr（>1 MB 轮转）
    ├── cloudflared.log(.1)  # cloudflared 输出（>2 MB 轮转）
    ├── cloudflared.pid      # 记录 "<pid>\n<exe_path>" 防误杀
    ├── audit.jsonl(.1)      # 工具调用审计日志（默认上限 2 MB）
    ├── ssh_known_hosts      # ssh_* 工具 TOFU 指纹库
    └── adb/adbkey           # adb_* 工具 RSA 主机密钥（若 $HOME/.android/adbkey 不存在）
```

### 3.3 配置与默认策略

- **网络与端口**：默认 `port = 8790`、`admin_port = 8791`。监听模式只有三档，逐级包含，管理页「网络」里按此顺序单选：

  | 模式 | 配置值 | 监听 | 隧道 | 谁能连 `/mcp` |
  |---|---|---|---|---|
  | 本机 | `net=local` | `127.0.0.1` | 不开 | 只有手机自己 |
  | 本机+局域网 | `net=lan` | `0.0.0.0` | 不开 | 手机 + 同一 Wi-Fi 设备（`http://<手机IP>:8790/mcp`） |
  | 本机+局域网+隧道 | `net=tunnel` | `0.0.0.0` | 开（cloudflared，`tunnel_token`） | 手机 + 同一 Wi-Fi + 公网地址 |

  三档都要 Bearer 令牌；主端口 `/admin` 在后两档挂载（令牌登录），带 `cf-ray`/`cf-connecting-ip` 的隧道请求一律 404。监听地址随模式强制（`config::net_host`）：本机档写了非回环 `host` 会改回 `127.0.0.1`，后两档写了回环 `host` 会改成 `0.0.0.0`（写具体某个局域网 IP 则保留）。没写 `net` 时：无 `tunnel_token` 为本机，有则为第三档。
- **旧配置迁移**：不再有「仅隧道」档。旧值 `tunnel`/`cloudflare`/`cf`/`lan+tunnel`/`tunnel+lan`/`lan-tunnel`/`both` 都归到第三档，`localhost`/`loopback` 归到本机，旧写法 `mode=lan|tunnel|local` 同样识别；启动时把配置文件里的旧值改写成规范值（`net=local|lan|tunnel`，并把被误用的 `mode` 改回 `full`），日志打印 `config: net=… migrated to net=…`。`cloudflare_setup` 自动建隧道后写 `net=tunnel`。
- 手机主动发起的连接（adb、SSH、`lan_scan`、`tcp_probe`）与监听模式无关，三档都能管局域网设备。
- **允许目录（`allowed_dirs`）**：Android 默认 `{home},/storage/emulated/0`。若要让 `read_file`/`write_file` 等读写 `/sdcard`，需用户在管理页点「所有文件访问」授予 `MANAGE_EXTERNAL_STORAGE`（Android 11+）或存储权限（Android ≤ 10）。
- **受保护路径（`protected_paths`）**：自动包含配置文件所在目录（即 `files/` 及其子目录 `logs/`），优先于 `allowed_dirs` 生效，防止远端文件工具篡改 `shellgate.env`、`admin.key`、`a11y.json` 或审计日志。另外包含 `.ssh`、`.cloudflared` 等敏感目录。
- **隧道传输协议**：支持 `tunnel_protocol=quic | http2 | auto`（或 `SHELLGATE_TUNNEL_PROTOCOL`），传递给 `cloudflared --protocol`；管理页「隧道协议」下拉可改。
- **协议看门狗**（`core/src/net.rs`）：协议为空/`auto`/`quic` 时，若 cloudflared 启动后 90 秒内没有一条注册连接（或连接全断超过 90 秒），或连续 3 次启动都没连上，自动以 `http2`（TCP 7844）重启，并把 `tunnel_protocol=http2` 写回 `shellgate.env`；`connection_info` / 管理页显示 `protocol`（当前）与 `protocol_configured`。显式设为 `http2` 时不干预。适用场景：家里路由器（如 T7 PassWall/FakeIP）吞掉 UDP 7844。

---

## 4. MCP 工具矩阵（当前 `0.4.2` 共 34 个；三 ABI：arm64-v8a、armeabi-v7a、x86_64）

> `tools/list` 依据编译开关与平台裁剪：Android 版剔除了 `ventoy_*`（无 `ventoy` feature）、`desktop_*`（仅 PC 桌面）和 `sysops`（`sys_maintain` 等，限定非 Android 的 Unix）。

| 分类 | 工具名 | 核心能力与 Android 专项细节 |
|---|---|---|
| **命令与作业 (7)** | `run_command`, `run_script`, `start_job`, `job_output`, `job_input`, `list_jobs`, `cancel_job` | 默认通过 `/system/bin/sh -c` 执行；`run_script` 支持 `sh`/`bash`/`python3`/`ash`；注意应用无 Root 权限，受 Android SELinux 与沙盒 UID（`u0_a*`）限制 |
| **文件与传输 (8)** | `read_file`, `write_file`, `edit_file`, `list_dir`, `search_files`, `file_hash`, `read_binary`, `write_binary` | 文本读写经 `Redactor` 脱敏；二进制传输走分块 Base64（每块 ≤ 1 MB），支持断点续传与整体 SHA-256 校验替换 |
| **策略与回滚 (4)** | `guarded_change`, `guarded_confirm`, `system_info`, `audit_tail` | `system_info` 返回 `edition: "android"` 与 `/proc` 内存/负载/存储；`audit_tail` 查看最近审计记录 |
| **网络诊断与隧道 (6)** | `lan_scan`, `http_request`, `tcp_probe`, `dns_lookup`, `connection_info`, `cloudflare_setup` | `lan_scan` 非特权 TCP 扫描同网段主机（SSH/HTTP/SMB/RDP/ADB 5555 等），并默认 mDNS 浏览 `_adb-tls-connect._tcp` / `_adb-tls-pairing._tcp` / `_adb._tcp`，在 `adb_services` 里直接给出 Android 11+ 无线调试的 IP:随机端口（`mdns=false` 关闭）；`tcp_probe` 测 RTT（min/avg/p95/max/jitter）与丢包；`cloudflare_setup` 一键创建/清理命名隧道 |
| **纯 Rust ADB 跳板 (4)** | `adb_pair`, `adb_shell`, `adb_screencap`, `adb_push` | 不依赖外部 `adb` 命令。`adb_pair` 用 6 位码做 Android 11+ SPAKE2 配对；`adb_shell` 同时兼容 TLS 1.3 无线调试与传统 `:5555`（优先 `shell_v2`，老设备自动回退 `shell_v1`）；`adb_screencap` 返回原始 PNG 图片；`adb_push` 支持推送最大 64 MB 文件并可选 `pm install -r -t`（需确认码） |
| **纯 Rust SSH 跳板 (3)** | `ssh_exec`, `ssh_upload`, `ssh_guarded_openwrt` | 不依赖外部 `ssh`/SFTP。支持密码/密钥、`ssh_known_hosts` TOFU 校验；`ssh_upload` 经标准输入原子写入（最大 32 MB，兼容 Dropbear）；`ssh_guarded_openwrt` 在路由器 `/tmp/.sg-guard-*` 部署死人开关回滚脚本，断连后自动恢复配置 |
| **本机无障碍控制 (2)** | `android_screen`, `android_act` | 读取控件树（自动屏蔽密码框文本）与 Android 11+ 截屏；执行点击、长按、设文本、滑动、系统全局键（返回/主页/电源菜单/锁屏等） |

---

## 5. 内部通信协议

### 5.1 Android 无线网络与无 `/etc/resolv.conf` 适配（`core/src/net.rs`）

Android 系统没有 `/etc/resolv.conf`，Go 编写的 `cloudflared` 在默认 pure-Go DNS 下会向 `[::1]:53` 发 SRV 查询 `_v2-origintunneld._tcp.argotunnel.com` 并失败退出。ShellGate 启动 `cloudflared` 时做两步处理：

1. 设置环境变量 `GODEBUG=netdns=cgo`，让 `cloudflared` 自身（如 API 连通检查）走 Bionic/libc 解析器；
2. Rust 侧先行通过 `tokio::net::lookup_host` 解析 `region1.v2.argotunnel.com:7844` 与 `region2.v2.argotunnel.com:7844`（各取前 4 个，IPv4 排前、IPv6 在后，最多 8 个），以 `--edge <ip:port>` 显式喂给 `cloudflared`，绕过 Go 的 SRV 发现流程。

### 5.2 无障碍本地 TCP 桥接协议（`core/src/android.rs` ↔ `SgA11yService.kt`）

- **连接发现**：`SgA11yService.onServiceConnected()` 绑定 `127.0.0.1:0`，生成 48 位随机十六进制 `secret`，写入 `<state_dir>/a11y.json`（`0600`）；`onDestroy()` 时删除该文件。
- **传输格式**：每次请求建立短连接 TCP，发送**单行 JSON**（`\n` 结尾），返回单行 JSON：
  - 请求：`{"secret":"<hex>","op":"tree|screenshot|click|long_click|scroll_forward|scroll_backward|set_text|tap|swipe|global|ping", ...}`
  - 成功：`{"ok": { ... }}`；失败：`{"err": "<reason>"}`
- **隐私与安全约束**：
  - `walk()` 遇到 `n.isPassword == true` 的节点强制置空显示文本；
  - `android::plan()` 在执行 `click`/`long_click` 时检查记忆的控件树文本，命中“删除/关机”等危险控件词（`desktop::risky_control`）、`power_dialog` 或 `set_text` 命中危险指令词时，一律走 `confirm_gate` 返回 `confirmation_required`。

### 5.3 WebView `SGApp` JS Bridge（`MainActivity.kt`）

页面加载 `http://127.0.0.1:<admin_port>/#k=<admin.key>`，`core/src/admin.html` 检测到 `window.SGApp` 后展开「手机」设置卡片，可用桥接接口如下：

| JS 方法 | 行为 |
|---|---|
| `running()` / `start()` / `stop()` | 查询或启停 `SgService` 前台服务 |
| `confirmStop()` | 弹出原生 `AlertDialog` 二次确认（解决 WebView 无确认框或误触问题），确认后停服并切到已停止页 |
| `autostart()` / `setAutostart(on)` | 读写 `SharedPreferences("sg").autostart`（控制开机/更新自启） |
| `batteryExempt()` / `requestBatteryExempt()` | 检测并跳转申请忽略电池优化 |
| `a11yEnabled()` / `openA11ySettings()` | 检测无障碍桥是否激活并跳转系统无障碍设置页 |
| `allFilesGranted()` / `requestAllFiles()` | 检测并申请 `MANAGE_EXTERNAL_STORAGE`（Android 11+）或存储读写权限 |
| `appVersion()` | 返回当前 APK `versionName` |

---

## 6. 安全模型与鉴权边界

1. **三层 HTTP 隔离**：
   - `/health`：免鉴权健康探活（仅返回版本与状态）。
   - `/mcp`：强制校验 `Authorization: Bearer <token>`（`policy::ct_eq` 常时间比较），令牌仅存于应用私有 `shellgate.env`。
   - `/admin`（管理页）：本地 `127.0.0.1:8791` 使用 `x-admin-key` 或 Bearer Token 登录；主端口 `/admin` 在 `net=lan` 与 `net=tunnel` 挂载，并带 `reject_tunneled` 中间件（`core/src/main.rs`），任何携带 `cf-ray` 或 `cf-connecting-ip` 请求头的隧道流量返回 `404`。只有本机档主端口只听回环。
   - Android 网络安全配置（`res/xml/network_security_config.xml`）：明文 http 只放行 `127.0.0.1`/`localhost`（WebView 管理页），其余必须 https。
2. **高危操作二次确认（`confirm_gate`）**：
   - 覆盖本地命令、`adb_shell`、`adb_push(install=true)`、`ssh_exec`、`ssh_guarded_openwrt`、`android_act` 等；
   - 按工具名与完整参数（剥离 `confirm_code` 后）做指纹哈希生成一次性确认码，超时作废。
3. **输出与审计脱敏**：
   - 工具返回 JSON 经 `Redactor::value()` 过滤公网 IPv4/IPv6、MAC（带进程内随机盐短哈希标签 `<mac:xxxxxx>`）、私钥、Token、配置域名与 PII；
   - `scrub_logged_args()`（`core/src/tools.rs`）落盘 `audit.jsonl` 前递归清洗入参：`password`/`passphrase`/`private_key`/`api_token`/`token`/`*_token`/`*_secret`、`Authorization`/`Cookie`/`X-Api-Key`/`X-Admin-Key` 等请求头、`adb_pair` 的配对码一律 `<redacted>`；`http_request` 的 `body` 与任何工具的 `stdin` 只记长度；之后再过一遍 `Redactor`。`confirm_code` 是一次性门控值，保留。
   - `Redactor` 除访问令牌与隧道令牌外，还会读取 `logs/admin.key` 和 `logs/a11y.json` 中的密钥值（按 mtime 变化重新读取）并一律打码。
   - 子进程环境：`platform::scrub_env` 去掉 `SHELLGATE_TOKEN`、`TUNNEL_TOKEN` 等配置值，`run_command`/作业看不到令牌。

---

## 7. 构建、签名与 CI/CD 流程

### 7.1 工具链前置要求

- **Rust**：stable + targets `aarch64-linux-android`（必需）及 `x86_64-linux-android`（模拟器用）
- **Android NDK**：API Level `24`（`aarch64-linux-android24-clang`、`x86_64-linux-android24-clang`、`llvm-ar`）
- **Go**：与 `cloudflare/cloudflared` 源码 `go.mod` 匹配（`CGO_ENABLED=1 GOOS=android`）
- **JDK & Android SDK**：JDK 17、Gradle `8.10.2`、Android SDK `compileSdk = 35`

### 7.2 手动本地构建步骤（对齐 `.github/workflows/android.yml`）

以下以 `arm64-v8a` 为例：

```bash
# 1. 设置 NDK 工具链变量
export API=24
export NDK="${ANDROID_NDK_LATEST_HOME:-$ANDROID_NDK_HOME}"
export BIN="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"
export NDKCC="$BIN/aarch64-linux-android${API}-clang"

# 2. 交叉编译 Rust 核心 (libshellgate.so)
cd core
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$NDKCC"
export CC_aarch64_linux_android="$NDKCC"
export AR_aarch64_linux_android="$BIN/llvm-ar"
cargo build --release --no-default-features --features edition-android --target aarch64-linux-android
mkdir -p ../editions/android/app/src/main/jniLibs/arm64-v8a
cp target/aarch64-linux-android/release/shellgate ../editions/android/app/src/main/jniLibs/arm64-v8a/libshellgate.so

# 3. 交叉编译 cloudflared (libcloudflared.so)
# 需在 cloudflared 源码目录执行：
CGO_ENABLED=1 GOOS=android GOARCH=arm64 CC="$NDKCC" \
  go build -trimpath -ldflags "-s -w -X main.Version=$CFD_TAG -X main.BuildTime=$(date -u +%F)" \
  -o ../editions/android/app/src/main/jniLibs/arm64-v8a/libcloudflared.so ./cmd/cloudflared

# 4. （可选）打入个人预设配置
# cp my-preset.env editions/android/app/src/main/assets/preset.env

# 5. 构建与签名 APK
cd ../editions/android
# 若不设置 SG_KEYSTORE，Release 默认使用 debug keystore 签名；更换签名密钥覆盖安装前需先卸载旧包
# export SG_KEYSTORE=/path/to/release.jks SG_KEYSTORE_PASS=... SG_KEY_ALIAS=shellgate SG_KEY_PASS=...
gradle --no-daemon assembleRelease assembleDebug
```

产物位于：`editions/android/app/build/outputs/apk/release/app-release.apk`。

### 7.3 GitHub Actions 流水线

`.github/workflows/android.yml` 在 `core/**`、`editions/android/**` 或自身变更时触发：

1. `native` Job：矩阵交叉编译 `arm64-v8a`、`armeabi-v7a`（`armv7-linux-androideabi`，Go `GOARCH=arm GOARM=7`）与 `x86_64` 的 `libshellgate.so` 和最新 tag 的 `libcloudflared.so`。
2. `apk` Job：合并三 ABI `.so`（缺任何一个即失败），构建 Release/Debug APK（支持 `ANDROID_KEYSTORE_B64` / `ANDROID_KEYSTORE_PASS` 密钥）。
3. `emulator-test` Job：在 KVM Android API 34 (`x86_64`) 模拟器中执行 `editions/android/ci-emulator-test.sh`。
4. `release` Job：当推送 `android-v<version>` 标签且与 `core/Cargo.toml` 版本一致时，生成 `SHA256SUMS` 并发布 GitHub Pre-release。分支推送只产出 Artifact（`apk`）。

> 签名：CI 无 `ANDROID_KEYSTORE_B64` 时用 debug 证书签名，与本地自签 APK 证书不同，**不能覆盖安装**，需先卸载（先记下隧道令牌与访问令牌）。想无缝升级，把同一 keystore 以 Base64 存入仓库 Secret。

---

## 8. 测试验证体系

1. **Rust 单元测试与条件编译检查**：

   ```bash
   cd core
   cargo check --no-default-features --features edition-android
   cargo test
   ```

   `edition-android` 下 90 项单测（含新增 `secret_files_masked_and_refreshed`、`adb_mdns_parse`、扩充的 `audit_args_scrub_secrets`）。Python 回归 `pytest -q tests`：267 通过。

2. **模拟器 E2E 回归（`editions/android/ci-emulator-test.sh`）**：
   - 安装 `test-debug.apk` → 授权通知 → 启动 `MainActivity` → 轮询等待 `files/logs/admin.key`；
   - 校验 `/health`、`401` 无密钥拦截、`run_command`（确认以 `u0_a*` 运行且 `$HOME` 正确）、`connection_info`、`lan_scan`、`http_request`；
   - 用内嵌 `libcloudflared.so` 起一条临时 Quick Tunnel 验证从公网 `trycloudflare.com` 穿透到手机 `/health` 与 `/mcp`；
   - 新增：`tcp_probe`、`dns_lookup`；`adb_pair` 能在沙盒内生成主机密钥；Quick Tunnel 遇 trycloudflare 429 限流重试 3 次后只跳过公网这一段（告警，不判失败）；`run_command` 的子进程环境里没有 `SHELLGATE_TOKEN`/`TUNNEL_TOKEN`；`rm -rf` 返回 `confirmation_required` 且目录仍在；带令牌/admin key 的请求头、正文、SSH 密码、ADB 配对码不进 `audit.jsonl`；`lan_scan` 返回 `adb_services`；隧道外访问 `/admin/` 为 404；WebView 无 `ERR_CLEARTEXT_NOT_PERMITTED`；三档监听模式各自验证连通性：本机档 `127.0.0.1` 能连、Wi-Fi 地址连不上、无 cloudflared 进程；本机+局域网档两者都能连、Wi-Fi 上 `/mcp` 无令牌 401、`/admin/` 能开、带 `cf-ray` 的 404、无 cloudflared；本机+局域网+隧道档两者都能连，同一端口经 Quick Tunnel 公网 `/health` 通、`/mcp` 401、`/admin/` 404，受管隧道（假令牌）被看门狗切到 `tunnel_protocol=http2`；旧配置 `net=lan+tunnel` + `host=127.0.0.1` 重启后被改写为 `net=tunnel` 且 Wi-Fi 地址可连（Android 10+ 应用读不了 `/proc/net/tcp`，连通性都用 `tcp_probe` 与 `toybox nc` 实测）；
   - 测试 `/api/restart` 原地 `reexec` 恢复，以及切回桌面后的后台保活。

---

## 9. 常见问题排障与待办演进（当前 `0.4.2`）

### 9.1 线上常见故障排查

| 现象 | 常见根因与处理 |
|---|---|
| `api.cloudflare.com:443` `pass`，但 8 个 Edge `:7844` 的 UDP/TCP 全 `fail` | 家用路由器（如 OpenWrt + 透明代理插件）开启 FakeIP 或仅劫持常用端口（未转发 `7844`/UDP），或宽带阻断 `:7844`。**解法**：在路由器插件把 `argotunnel.com`（含 `*.v2.argotunnel.com`）加进直连 + FakeIP 绕过，或把手机设为不走代理；若宽带本身拦截 UDP 7844，需让代理放行 `7844` 并在管理页把「隧道协议」设为 HTTP/2（看门狗通常会在 90 秒内自动切换）。 |
| 息屏几分钟后隧道掉线 | 系统电池优化或国产 ROM 后台查杀。在管理页开启「后台常驻（忽略电池优化）」并在系统「应用启动管理」设为手动允许后台/自启，同时将通知栏保留在前台。 |
| `read_file`/`list_dir` 无法访问 `/sdcard` | 未授予 `MANAGE_EXTERNAL_STORAGE`；在管理页点击「所有文件访问 → 去允许」。 |
| 覆盖安装本地编译 APK 失败 | 本地构建与 CI 构建签名证书不同（CI 未配 keystore 时为 debug 证书），与官方 Release 或他人的密钥不同，需先记下 `tunnel_token` 再卸载旧版安装。 |

### 9.2 审计待办处理情况（2026-12-07，分支 `android-ext`）

1. ~~审计参数脱敏补漏~~：已修。`api_token`、请求头、正文、`stdin`、配对码均不落盘；`admin.key`、`a11y.json` 密钥进入 `Redactor`。
2. ~~`tunnel_protocol` 界面与自动切换~~：已修。管理页下拉 + 看门狗自动降级 http2 并持久化。
3. ~~Android 11+ 无线调试自动发现~~：已修。`lan_scan` 的 `adb_services`。
4. ~~双 ABI 产物~~：已修。CI 产物含 `arm64-v8a`、`armeabi-v7a`、`x86_64`。
5. 隧道模式监听 `0.0.0.0` 的回退（会让同 Wi-Fi 设备直连 `/mcp`、`/admin`）：已改回只听 `127.0.0.1`。
6. **`adb_pair`/`adb_shell` 在手机上首次生成主机密钥失败**（反重力版同样存在）：libadb 0.9.0 用 `hard_link()` 落盘 `adbkey`，Android 对应用禁止硬链接，报 `Permission denied (os error 13)`。已在 `core/src/adb.rs` 的 `seed_key_without_hardlink()` 先用 `create_new` + `0600` 写好密钥对，libadb 只做读取；模拟器 e2e 检查 `files/logs/adb/adbkey` 生成且无权限错误。

仍未做：`connection_info` 不自动跑 7844 探测（用 `tcp_probe` 手动查，避免每次调用增加延迟）；adb/ssh 工具对真实目标的端到端测试只能在有真机的局域网做，模拟器里只测了参数脱敏和失败路径。
