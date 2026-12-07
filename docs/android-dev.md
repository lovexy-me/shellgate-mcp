# ShellGate Android 版完整开发文档

> 适用基线：`core/Cargo.toml` `0.4.1`（含本地工作区 `adb`、`ssh-jump`、`tcp_probe`/`dns_lookup`、`tunnel_protocol` 与 `/admin` 访问控制扩展）  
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

- **网络与端口**：默认 `port = 8790`、`admin_port = 8791`；若无 `tunnel_token` 默认 `net = local`（仅监听 `127.0.0.1`），填有 `tunnel_token` 时自动为 `net = tunnel`（监听 `0.0.0.0`）。
- **允许目录（`allowed_dirs`）**：Android 默认 `{home},/storage/emulated/0`。若要让 `read_file`/`write_file` 等读写 `/sdcard`，需用户在管理页点「所有文件访问」授予 `MANAGE_EXTERNAL_STORAGE`（Android 11+）或存储权限（Android ≤ 10）。
- **受保护路径（`protected_paths`）**：自动包含配置文件所在目录（即 `files/` 及其子目录 `logs/`），优先于 `allowed_dirs` 生效，防止远端文件工具篡改 `shellgate.env`、`admin.key`、`a11y.json` 或审计日志。另外包含 `.ssh`、`.cloudflared` 等敏感目录。
- **隧道传输协议**：支持 `tunnel_protocol=quic | http2 | auto`（或 `SHELLGATE_TUNNEL_PROTOCOL`），传递给 `cloudflared --protocol`。

---

## 4. MCP 工具矩阵（当前 `0.4.1` 共 34 个）

> `tools/list` 依据编译开关与平台裁剪：Android 版剔除了 `ventoy_*`（无 `ventoy` feature）、`desktop_*`（仅 PC 桌面）和 `sysops`（`sys_maintain` 等，限定非 Android 的 Unix）。

| 分类 | 工具名 | 核心能力与 Android 专项细节 |
|---|---|---|
| **命令与作业 (7)** | `run_command`, `run_script`, `start_job`, `job_output`, `job_input`, `list_jobs`, `cancel_job` | 默认通过 `/system/bin/sh -c` 执行；`run_script` 支持 `sh`/`bash`/`python3`/`ash`；注意应用无 Root 权限，受 Android SELinux 与沙盒 UID（`u0_a*`）限制 |
| **文件与传输 (8)** | `read_file`, `write_file`, `edit_file`, `list_dir`, `search_files`, `file_hash`, `read_binary`, `write_binary` | 文本读写经 `Redactor` 脱敏；二进制传输走分块 Base64（每块 ≤ 1 MB），支持断点续传与整体 SHA-256 校验替换 |
| **策略与回滚 (4)** | `guarded_change`, `guarded_confirm`, `system_info`, `audit_tail` | `system_info` 返回 `edition: "android"` 与 `/proc` 内存/负载/存储；`audit_tail` 查看最近审计记录 |
| **网络诊断与隧道 (6)** | `lan_scan`, `http_request`, `tcp_probe`, `dns_lookup`, `connection_info`, `cloudflare_setup` | `lan_scan` 非特权 TCP 扫描同网段主机（SSH/HTTP/SMB/RDP/ADB 5555 等）；`tcp_probe` 测 RTT（min/avg/p95/max/jitter）与丢包；`cloudflare_setup` 一键创建/清理命名隧道 |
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
   - `/admin`（管理页）：本地 `127.0.0.1:8791` 使用 `x-admin-key` 或 Bearer Token 登录；主端口 `/admin` 挂载了 `reject_tunneled` 中间件（`core/src/main.rs`），任何携带 `cf-ray` 或 `cf-connecting-ip` 请求头的公网隧道流量直接返回 `404`。
2. **高危操作二次确认（`confirm_gate`）**：
   - 覆盖本地命令、`adb_shell`、`adb_push(install=true)`、`ssh_exec`、`ssh_guarded_openwrt`、`android_act` 等；
   - 按工具名与完整参数（剥离 `confirm_code` 后）做指纹哈希生成一次性确认码，超时作废。
3. **输出与审计脱敏**：
   - 工具返回 JSON 经 `Redactor::value()` 过滤公网 IPv4/IPv6、MAC（带进程内随机盐短哈希标签 `<mac:xxxxxx>`）、私钥、Token、配置域名与 PII；
   - `scrub_logged_args()`（`core/src/tools.rs`）会在落盘 `audit.jsonl` 前清洗部分入参，但**当前仍有待补漏点**（见第 9 节）。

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

1. `native` Job：矩阵交叉编译 `arm64-v8a` 与 `x86_64` 的 `libshellgate.so` 和最新 tag 的 `libcloudflared.so`。
2. `apk` Job：合并双 ABI `.so`，构建 Release/Debug APK（支持 `ANDROID_KEYSTORE_B64` / `ANDROID_KEYSTORE_PASS` 密钥）。
3. `emulator-test` Job：在 KVM Android API 34 (`x86_64`) 模拟器中执行 `editions/android/ci-emulator-test.sh`。
4. `release` Job：当推送 `android-v<version>` 标签且与 `core/Cargo.toml` 版本一致时，生成 `SHA256SUMS` 并发布 GitHub Pre-release。

---

## 8. 测试验证体系

1. **Rust 单元测试与条件编译检查**：

   ```bash
   cd core
   cargo check --no-default-features --features edition-android
   cargo test
   ```

   当前包含 `android.rs`、`adb.rs`、`ssh.rs`、`redact.rs`、`tools.rs` 等 `88` 项单测。

2. **模拟器 E2E 回归（`editions/android/ci-emulator-test.sh`）**：
   - 安装 `test-debug.apk` → 授权通知 → 启动 `MainActivity` → 轮询等待 `files/logs/admin.key`；
   - 校验 `/health`、`401` 无密钥拦截、`run_command`（确认以 `u0_a*` 运行且 `$HOME` 正确）、`connection_info`、`lan_scan`、`http_request`；
   - 用内嵌 `libcloudflared.so` 起一条临时 Quick Tunnel 验证从公网 `trycloudflare.com` 穿透到手机 `/health` 与 `/mcp`；
   - 测试 `/api/restart` 原地 `reexec` 恢复，以及切回桌面后的后台保活。

---

## 9. 常见问题排障与待办演进（当前 `0.4.1` 已知边界）

### 9.1 线上常见故障排查

| 现象 | 常见根因与处理 |
|---|---|
| `api.cloudflare.com:443` `pass`，但 8 个 Edge `:7844` 的 UDP/TCP 全 `fail` | 家用路由器（如 OpenWrt + 透明代理插件）开启 FakeIP 或仅劫持常用端口（未转发 `7844`/UDP），或宽带阻断 `:7844`。**解法**：在路由器插件把 `argotunnel.com`（含 `*.v2.argotunnel.com`）加进直连 + FakeIP 绕过，或把手机设为不走代理；若宽带本身拦截 UDP 7844，需让代理放行 `7844` 并在 `shellgate.env` 配置 `tunnel_protocol=http2`。 |
| 息屏几分钟后隧道掉线 | 系统电池优化或国产 ROM 后台查杀。在管理页开启「后台常驻（忽略电池优化）」并在系统「应用启动管理」设为手动允许后台/自启，同时将通知栏保留在前台。 |
| `read_file`/`list_dir` 无法访问 `/sdcard` | 未授予 `MANAGE_EXTERNAL_STORAGE`；在管理页点击「所有文件访问 → 去允许」。 |
| 覆盖安装本地编译 APK 失败 | 本地构建通常使用 debug 签名，与官方 Release 或他人的密钥不同，需先记下 `tunnel_token` 再卸载旧版安装。 |

### 9.2 当前版本待修复/演进项（来自审计）

1. **审计参数脱敏补漏**：`scrub_logged_args()`（`core/src/tools.rs`）目前只抹除 `password`、`private_key`、`passphrase`、`code`，尚未抹除 `cloudflare_setup` 的 `api_token`、`http_request` 的 `headers`/`body` 以及 `stdin`；同时 `a11y.json` 的 `secret` 和 `admin.key` 尚未加入 `Redactor::secrets`。
2. **`tunnel_protocol` 界面与自动切换**：目前仅支持在 `shellgate.env` 手动配置 `tunnel_protocol=http2`，管理页 UI 开关与 QUIC 失败自动降级看门狗尚未落地。
3. **Android 11+ 无线调试自动发现**：目前 `lan_scan` 不扫描 `_adb-tls-connect._tcp` mDNS 服务，连 Android 11+ 随机端口仍需先人工从目标机屏幕读取端口号。
4. **双 ABI 产物**：本地手动打包的 `shellgate-android-0.4.1.apk` 目前只含 `arm64-v8a`，32 位旧设备需补编 `armeabi-v7a` 或走 CI 构建。
