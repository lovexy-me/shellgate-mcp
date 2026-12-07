# ShellGate MCP 审计修复与第二期演进开发文档（资源受限优先版）

> 本文档面向协作开发的 AI / 工程师，基于对 `shellgate-mcp`（基线版本 `core/Cargo.toml` `0.4.1`）的源码审计与全网同类项目横向对比整理而成。
>
> **核心工程原则（最高优先级）**：
> 在路由器（如 360T7 / MT7981，128 MB Flash / 有限 RAM）、WinPE 内存盘和手机后台进程等**严格资源受限条件下，优先最大化提升 ShellGate 的运行效率与输出脱敏能力**；一切新增功能不得牺牲小闪存设备的体积、常驻内存和响应延迟。

---

## 0. 资源红线、工程原则与验证基线

### 0.1 资源预算红线（必须遵守）
1. **零多余依赖进小设备**：重型能力（如 `pty`、`ssh-jump`、`desktop` 图像编解码）必须用 Cargo `optional = true` 依赖 + `#[cfg(feature = ...)]` 彻底隔离，`edition-openwrt` 严禁引入膨胀依赖。
2. **杜绝 O(文件大小) 内存峰值**：文件读取与搜索必须流式/按块处理，避免整文件读入内存导致小内存设备 OOM。
3. **减少 `fork + exec` 与重复扫描**：高频只读查询优先用进程内轻量系统调用/原生接口（如 `ubus`、TCP 探测）代替反复起 `/bin/sh`；脱敏器必须用预筛与合并规则避免数十遍无效字符串拷贝。
4. **双端一致原则**：脱敏（`core/src/redact.rs` & `editions/wsl/src/shellgate/redact.py`）、策略与审计哈希链修改必须两边同步，共享语料（`tests/redact_corpus.tsv`、`tests/danger_corpus.tsv`、`tests/sudo_corpus.tsv`）保持 100% 一致。

### 0.2 验证命令基线
```sh
# 1. Rust 单元测试（当前基线 80 passed）
cd core && cargo test

# 2. 全 Edition 条件编译与二进制体积检查
cargo check --no-default-features --features edition-openwrt
cargo check --no-default-features --features edition-android
cargo check --no-default-features --features edition-portable
cargo check --no-default-features --features edition-pe
cargo check --no-default-features --features edition-linux

# Release 体积基线对比（修改前后务必记录 aarch64/x86_64 产物字节数）
# cargo build --release --no-default-features --features edition-openwrt

# 3. Python 与端到端测试（需在装有 pytest 的环境执行）
pytest -q
SHELLGATE_BIN=core/target/release/shellgate pytest -q tests/test_e2e.py
```

---

# 第一期：已定位 Bug、资源瓶颈与脱敏能力加固

## 1. P0：高优先级功能 Bug 与文档落差

### [BUG-01] `edition-android` 与 `edition-portable` 默认 `admin_port` 为 `0`，导致本地管理页与 `admin.key` 不启动

- **现象与影响**：
  - `edition-android` 首次启动（未通过 `preset.env` 显式写 `admin_port=8791` 时）不会启动 `127.0.0.1:8791` 管理页，也不会生成 `<state_dir>/admin.key`，导致 Android `MainActivity` 等待超时并报错；`editions/android/ci-emulator-test.sh` 也会卡在等待 `files/logs/admin.key`。
  - `edition-portable` 同样不会在首次启动时监听 `127.0.0.1:8791`，与 `editions/portable/README.txt` 描述不符。
- **代码定位**：
  - `core/Cargo.toml#L38-L45`、`core/src/config.rs#L447,L517`、`core/src/main.rs#L458-L467`
  - `editions/android/app/src/main/java/io/shellgate/app/SgService.kt#L140-L146`、`MainActivity.kt#L60-L80`
- **根因**：`core/src/config.rs#L447` 使用 `cfg!(all(feature = "admin-lite", not(feature = "admin")))` 判断默认端口，而 `admin = ["admin-lite", "net-tools"]`，启用 `admin` 后 `not(feature = "admin")` 为 `false`。
- **修复建议**：
  1. 在 `core/src/config.rs#L447` 显式按 edition 控制默认管理端口（如 `cfg!(any(feature = "edition-openwrt", feature = "edition-android", feature = "edition-portable"))` 默认 `8791`）。
  2. 为 `core/src/config.rs` 添加不同 edition 下的单元测试，并实测生成 `admin.key` 与 `http://127.0.0.1:8791/api/status` 返回 `200`。

### [GAP-01] OpenWrt 默认配置下，`guarded_change` 无法在路由器整机重启后补做回滚

- **现象与影响**：`editions/openwrt/README.md#L71` 与 `core/src/tools.rs#L248` 声明“路由器重启后也会补做回滚”，但 `editions/openwrt/files/env.example#L17` 将 `SHELLGATE_STATE_DIR` 设为 `/var/log/shellgate`（OpenWrt 内存 `/tmp`），而 `core/src/guard.rs#L35-L37` 将快照存放在 `<state_dir>/guard/<id>/`，整机重启后快照丢失。
- **修复建议**：
  - **推荐（兼顾护闪存与真回滚）**：新增 `SHELLGATE_GUARD_DIR`（默认 `<state_dir>/guard`）；OpenWrt 默认指向持久目录（如 `/etc/shellgate/guard`），仅在执行 `guarded_change` 时写入并在确认或 7 天清理时删除，日常审计日志仍保留在内存 `/var/log/shellgate`。并将 `guard_dir` 纳入 `protected_paths`。
  - 或在文档与工具描述中明确区分“进程重启可恢复”与“整机重启需持久化目录”。

### [GAP-02] GitHub Release 标签滞后于源码

- `main` 已是 `0.4.1`，但 GitHub Releases 尚未发布 `openwrt-v0.4.*`、`pe-v0.4.*` 等拆分标签，导致 `editions/openwrt/files/install.sh` 只能下载到 `v0.2.7`。完成第一期修复与测试后应及时打标发版。

---

## 2. P0/P1：运行效率与资源占用优化专项（新增核心专项）

> 代码审计直接发现当前版本存在 4 处明显的内存/CPU/体积浪费点，对 360T7 等嵌入式路由器和手机端影响尤为直接。

### [OPT-01]（P0）`read_file` 与 `search_files` 全文件读入内存，存在 OOM 风险

- **代码定位**：
  - `core/src/tools.rs#L1286-L1297`（`read_file`）：先 `fs::read(&p)` 把整文件读入 `Vec<u8>`，再转 `String` 并 `split_inclusive('\n').collect::<Vec<&str>>()`，即使只读 `offset=1, limit=200` 也会分配全文件内存。
  - `core/src/tools.rs#L1645-L1650`（`search_files`）：对每个 ≤ 5 MB 文件 `read_to_end` 全量读入内存。
- **修复建议**：
  1. `read_file` 改用 `BufReader` 逐行流式扫描：记录总行数并跳过前 `offset - 1` 行，仅把 `limit` 区间内的行写入返回字符串（单行截断 4000 chars），内存从 `O(文件大小)` 降至 `O(返回窗口大小)`；同时先 `read_to_end` 前 8 KB 检测二进制 `\0` 避免把巨型二进制文件当文本扫行。
  2. `search_files` 改用 `BufReader::lines()` / `read_until(b'\n')` 流式逐行匹配，复用单个行缓冲区，消除每文件 MB 级堆分配。
- **验收标准**：对一个 20 MB 文本文件调用 `read_file(offset=1, limit=50)`，进程 RSS 增量 < 1 MB；结果格式、行号与 `total_lines`、`truncated` 与原行为完全一致。

### [OPT-02]（P0）条件编译与 Cargo 依赖裁剪（消除小设备上的无用编译与体积膨胀）

- **代码定位**：
  - `core/Cargo.toml#L20-L22`：`miniz_oxide = "0.8"` 和 `jpeg-encoder = "0.6"` 是**强制依赖（未设 `optional = true`）**，即使 `edition-openwrt` 完全没有截图工具也会拉入依赖图。
  - `core/src/main.rs#L6-L33`：`mod desktop;`、`mod desktop_linux;`、`mod ventoy;`、`mod android;`、`mod sysops;` 未全部配合 `#[cfg(...)]` 裁剪，不仅增加各平台编译时间和二进制符号，也让无关代码参与静态分析。
- **修复建议**：
  1. 将 `miniz_oxide` 和 `jpeg-encoder` 改为 `optional = true`，仅在启用桌面/图像编码的 feature（如 `desktop`、Linux/Windows 桌面构建）时启用；`desktop.rs` / `desktop_linux.rs` / `desktop_win.rs` / `ventoy.rs` / `android.rs` / `sysops.rs` 尽量按目标平台和 feature 做 `#[cfg(...)]` 模块级隔离。
  2. 核查 `regex` crate 的 features（`core/Cargo.toml#L13`）：评估仅保留实际需要的 Unicode 特性（目前仅 `netsh_key` 含中文固定词组，UTF-8 字面量不需要重型通用 Unicode 数据表），可显著缩小 OpenWrt 静态 musl 二进制体积与 DFA 内存。
- **验收标准**：对比改动前后 `edition-openwrt`（`aarch64-unknown-linux-musl`）Release 二进制大小与 `cargo test` 全通过。

### [OPT-03]（P1）`HeadTail` 逐字节拷贝与 MCP 响应无谓 Pretty 格式化开销

- **代码定位**：
  - `core/src/exec.rs#L29-L42`：`HeadTail::push` 对管道每次读到的 `[u8]` 执行逐字节循环（`for &b in data` + `VecDeque::pop_front`）。
  - `core/src/main.rs#L171`：`serde_json::to_string_pretty(&value)` 每次工具调用都输出带缩进和换行的 JSON，既增加堆分配也放大通过 Cloudflare Tunnel 传输的报文体积。
  - `core/src/tools.rs#L681-L708`：`call()` 先克隆全量 `args` 跑一遍脱敏写审计，再对整棵结果 JSON 树跑一遍脱敏（包括大量纯状态枚举与固定提示字符串）。
- **修复建议**：
  1. `HeadTail::push` 改为基于切片长度计算直接 `extend_from_slice` 与批量 `drain(..excess)`，消除逐字节循环。
  2. `main.rs#L171` 改用紧凑 `serde_json::to_string(&value)`（JSON-RPC 客户端解析无任何区别，传输字节更少、序列化更快）。
  3. `call()` 中跳过已知纯常量字段（如 `status`、`exit_code`、`timed_out`、`truncated` 等非字符串/静态键）和只读布尔值的无效递归开销（`Value::String` 才进脱敏，已有匹配），并在 `Redactor::text` 内加 Fast Path（见 `PERF-01`）。

---

## 3. P1 / P2：输出脱敏能力最大化（精度 + 速度双提升）

> 相关文件：`core/src/redact.rs`、`editions/wsl/src/shellgate/redact.py`、`tests/redact_corpus.tsv`、`tests/test_redact.py`

### [SEC-01]（P1）非 `PRIVATE KEY` 结尾的多行私钥块漏脱敏

- **定位**：`core/src/redact.rs#L73`、`redact.py#L25`。
- **漏洞**：`r.pem` 只匹配 `-----BEGIN ... PRIVATE KEY-----` 到 `-----END ... PRIVATE KEY-----`，漏掉 OpenVPN 静态密钥（`-----BEGIN OpenVPN Static key V1-----`）和 PGP 私钥块（`-----BEGIN PGP PRIVATE KEY BLOCK-----`）。
- **修复**：扩展为覆盖 `PRIVATE KEY(?: BLOCK)?` 及 `OpenVPN Static key V\d+`，同时不误伤公钥证书（`CERTIFICATE`）。在 `tests/redact_corpus.tsv` 补充用例。

### [SEC-02]（P1）运行时随机密钥（`admin.key`、`a11y.json` `secret`）未纳入 `self.secrets`

- **定位**：`core/src/redact.rs#L328-L338`、`core/src/admin.rs#L31-L52`、`core/src/android.rs#L36-L39`。
- **漏洞**：`for_settings` 仅注入了 `token` 与 `tunnel_token`；40 位 hex 的 `admin.key` 和 Android `a11y.json` 的 `secret` 若被命令裸打印（前后 24 字符无 `key`/`token` 上下文），纯小写 hex 不会命中 `r.run` 或 `hex_in_key_ctx`。
- **修复**：将 `admin.key` 注入 `Redactor::secrets`；Android 端同步保护 `a11y.json` 中当前生效的 `secret`。

### [SEC-03]（P1）URL 认证仅支持 `user:pass@`，漏掉单 Token URL（`https://<token>@host`）

- **定位**：`core/src/redact.rs#L114`、`redact.py#L72`。
- **漏洞**：`url_userinfo` 强依赖冒号 `:`，导致 `https://<token>@github.com/org/repo.git` 在无已知前缀时直接漏出。
- **修复**：对带 `://` 的单段 `userinfo@`（排除 `git`、`root`、`admin`、`user`、`anonymous`、`ubuntu` 等常见用户名，且满足长度 ≥ 16 或高熵/hex 特征）将用户段替换为 `<x>`；保留 `git@github.com:` 与 `http://admin@192.168.1.1/`。

### [SEC-04]（P1）未加引号的 `kv` / `secret_flag` 值在 `,` 和 `;` 处提前截断

- **定位**：`core/src/redact.rs#L74-L76,L121-L123`、`redact.py#L26-L28,L79-L81`。
- **漏洞**：未加引号匹配体 `[^\s"',;]+` 在密码内部包含 `,` 或 `;` 时（如 `password=abc,123`、`PSK=foo;bar`）只遮住前半段，后半段明文泄露。
- **修复**：先捕获完整非空白值（必要时含 `,` / `;`），再识别并剥离紧靠空白或行尾的结构性尾部标点 `,` / `;`（保留 JSON 分隔符与 shell 语句尾分号），主体替换为 `<x>`。

### [SEC-05]（P2）`vendor` / `prefixed` 规则合并去重与常见新前缀补全

- **定位**：`core/src/redact.rs#L82,L109-L113,L693-L709`、`redact.py#L34,L67-L71`。
- **漏洞与冗余**：`r.vendor` 与 `EXTRA_SPEC["prefixed"]` 高度重叠却不同步（`ibp_`、`cfat_`、`cfut_`、`xai-` 仅在前者），且缺少 Stripe（`sk_live_`/`rk_live_`）、Slack/Discord Webhook 秘密段、Telegram Bot Token 等。
- **修复**：**合并去重为同一组前缀列表**（既消除漏网，又减少 1 轮全文本扫描！），并评估在严格不误杀 `git commit`、`sha256sum`、`rx_bytes` 的前提下对 32–59 位混合大小写+数字+符号的高熵裸串做识别。

### [SEC-06]（P2）OpenWrt / 家庭宽带场景隐私增强（DDNS 域名、IPv6 短前缀）

- **定位**：`core/src/redact.rs#L328-L338,L620-L665`。
- **改进**：支持从 OpenWrt `/etc/config/ddns` 自动/按开关提取 `domain` / `lookup_host` 加入 `redact_domains`（防泄露可反查公网 IP 的 DDNS 域名）；补充公网 `2000::/3` 短前缀 CIDR（如 `240e:3b7::/32` 类形式）脱敏且不误杀时间/C++ 符号。

### [PERF-01]（P0/P1）脱敏引擎重构：预筛 + 快路径 + 降低内存分配（最核心效率优化）

- **定位**：`core/src/redact.rs#L388-L412,L414-L711`。
- **现状问题**：每次 `Redactor::text` 对文本串行执行约 36+ 轮正则扫描，每命中一条就重新构造一次新 `String`，在 100 KB 输出 + MT7981 CPU 上开销可观。
- **优化设计（最大化效率 + 零精度损失）**：
  1. **ASCII / 长度快路径**：空串、纯空白、长度 < 6 且不含公网特征的数字直接跳过大表扫描。
  2. **`regex::RegexSet` 批量预筛**：将 `EXTRA_SPEC` 与主正则规则编入按组构建的 `RegexSet`（仅编译一次）。当 `RegexSet::matches(t)` 返回全空时，**零额外分配直接返回原字符串**；有命中时**只遍历命中的规则下标**执行替换！
  3. **去重合并规则**：合并 `vendor` 与 `prefixed`、`cli_pw` 与 `mysql_p`/`sshpass_p`（注意 `core/src/redact.rs#L83` 与 `L117-L118` 存在规则功能重叠！应统一归并，避免同一命令行匹配两次）。
  4. **单次遍历或 `Cow<str>` 零拷贝返回**：未发生任何替换时返回 `Cow::Borrowed` 或避免多余 `.to_string()` 克隆。
- **验收标准**：`tests/redact_corpus.tsv` 全部用例 100% 一致；在 `core/src/redact.rs` 增加 benchmark/对比测试，验证 100 KB 混合日志脱敏耗时与分配次数显著下降。

---

# 第二期：基于全网同类对比的轻量级能力演进

## 4. 全网同类项目优缺点对比摘要

| 赛道 | 代表项目 | 可借鉴优点 | 缺点 / 局限 | 对 ShellGate 的启示 |
|---|---|---|---|---|
| **通用终端 & 文件** | `wonderwhy-er/DesktopCommanderMCP` | 持久化交互终端；`edit_block` 模糊匹配 + diff；搜索会话分页 | 无脱敏、无确认码、无回滚；Node 生态重，无法进路由器/WinPE | **吸收其编辑容错与搜索分页**，但仅按需在 PC/Linux 启用重型能力 |
| **SSH 远控** | `ssh-mcp`、`ssh-mcp-server` | 解析 `~/.ssh/config` 批量接管远端主机 + SFTP | 无护栏、无脱敏、无回滚 | 补强手机/PE 跳板机的轻量内网探测，进阶可选独立 `ssh-jump` feature |
| **容器沙箱** | `pottekkat/sandbox-mcp` | Docker 容器强隔离 | 不适用路由器、WinPE 与真机运维 | ShellGate 坚持真机运维定位，靠策略与只读/白名单护栏控险 |
| **OpenWrt 专用** | `GlassOnTin/openwrt-mcp`、`openwrt-mcp-server` | **结构化 `ubus_call`（免 shell）**；Deny-by-default 限流；TOTP 解锁（`mfa_unlock`） | 仅支持 OpenWrt；跨端能力与脱敏体系弱 | **高优引入免 shell `ubus_call`（直接省掉路由 `fork sh` 开销）**、限流与 `readonly` |
| **桌面 & 移动 GUI** | `Windows-MCP`、`mobile-mcp` | UI 树 DOM 过滤降噪（`use_dom`）；跨平台抽象 | 桌面缺脱敏确认；移动端大多需接电脑 ADB | 保留 ShellGate 手机内置无障碍+隧道独立运行的优势，**增加 UI 树降噪省 Token** |
| **治理网关** | `amin-ale/mcp-audit-gateway` | Per-tool RBAC；速率限制；**防篡改审计日志**；PII 脱敏 | 需独立部署反代层，增加链路与资源占用 | 把**防篡改哈希链审计与限流直接内建进轻量二进制**，零额外进程 |

---

## 5. 第二期演进需求设计（按资源性价比排序）

### [P2-01] OpenWrt 结构化无壳工具（`ubus_call`）—— 既安全又大幅省 CPU

- **收益**：在 OpenWrt 上替代大量 `run_command("ubus call ...")` 与文本管道解析，**免去 `fork /bin/sh` 进程开销**，且在 `allowlist` / `readonly` 模式下可直接安全查询网络接口、无线客户端（`hostapd.*`/`iwinfo`）、系统负载和 DHCP 状态；返回值直接过 `Redactor`。
- **实现约束**：通过 `exec::run_argv` 直接调 `/bin/ubus`（不经过 shell），严格校验参数不含控制字符；仅在检测到 OpenWrt 或 Linux 目标按需注册，体积增量控制到极小（目标 < 20–30 KB）。

### [P2-02] 轻量策略增强：`readonly` 模式、工具级 ACL、限流与可选 TOTP 提权

- **零新依赖实现**：
  1. `SHELLGATE_MODE=readonly`：在 `tools/list` 和 `dispatch` 仅放行只读工具，拦截所有命令执行和文件修改。
  2. `SHELLGATE_DISABLED_TOOLS` / `SHELLGATE_ALLOWED_TOOLS`：按工具名精细裁剪暴露面。
  3. `SHELLGATE_RATE_LIMIT`（如 `60/m`）：内存中单计数器/滑动窗口限流，防止 AI 死循环把 360T7 CPU 或日志写满。
  4. 可选 `SHELLGATE_TOTP_SECRET` + `mfa_unlock`：用轻量纯算法（HMAC-SHA1，~50 行代码无重依赖）实现限时高危窗口解锁。

### [P2-03] 零依赖防篡改哈希链审计日志

- **复用现有 `sha2` crate（零体积增量）**：在 [core/src/audit.rs](file:///data/home/shellgate-mcp/core/src/audit.rs) 与 Python `audit.py` 中可选开启 `SHELLGATE_AUDIT_CHAIN=1`，每条 JSONL 增加 `seq` 与 `prev`（上一行 SHA-256），轮转 `.jsonl.1` 时在新文件首行记录锚点；`audit_tail` 返回 `chain_ok` 校验状态。

### [P2-04] 内网诊断增强（`tcp_probe` / `dns_lookup`）—— 零新依赖赋能 Android & WinPE 跳板

- **背景**：Android（未 root）和精简 WinPE 缺少 `ping`/`mtr`/`dig`。
- **设计**：在现有 `net-tools`（[core/src/lan.rs](file:///data/home/shellgate-mcp/core/src/lan.rs)）复用 Tokio `TcpStream` 和系统 DNS 解析器增加：
  - `tcp_probe(host, port, count=5, interval_ms=200)`：无需 root ICMP 权限即可测得 `min/avg/max/p95` RTT、抖动与失败率，直接服务于局域网/路由器卡顿诊断。
  - `dns_lookup(name)`：探测 DNS 解析耗时与结果（区分带宽问题还是 DNS 慢）。

### [P2-05] `edit_file` 容错增强与 UI 树降噪（低开销提效）

- **`edit_file` 仅失败兜底**：默认仍走精确字符串匹配（零额外开销）；当传入 `match_mode="normalized"` 或 `"fuzzy"` 且精确匹配失败时，才执行空白归一化或行级模糊匹配，并返回 diff 提示。
- **UI 树降噪（省 Token & 传输带宽）**：为 `desktop_tree` 与 `android_screen(action="tree")` 增加 `interactive_only: bool`，过滤纯布局容器节点，显著降低单次请求体积和模型推理耗时。

### [P2-06] 重型拓展能力（严格 Feature 隔离，严禁进 `edition-openwrt`）

> 以下特性**必须**通过独立 Cargo feature 开关隔离，小闪存路由器默认编译完全剔除：

1. **大目录分页搜索会话（`search_start` / `search_next` / `search_stop`）**：带最大并发数与 TTL 自动回收；OpenWrt 保持原有有界 `search_files`。
2. **持久化交互终端（feature = `pty`）**：仅桌面/WSL/Linux 版按需开启，限制最大并发数与空闲超时自动销毁。
3. **内置轻量 SSH 跳板（feature = `ssh-jump`）**：供 `edition-android` / `edition-pe` / `edition-portable` 在目标主机无系统 `ssh` 二进制时使用；目标命令强制过 `Policy::gate` 与脱敏，且严格评估包体增量后决定是否引入。

---

## 6. 优化后的实施排期与验收矩阵

| 阶段 | 包含任务 | 核心资源与功能验收指标 |
|---|---|---|
| **Stage 1：止血与底层提效** | `BUG-01`、`GAP-01`、`OPT-01`~`OPT-03` | 1. `android` / `portable` 默认正常生成 `admin.key` 并起 `8791`；<br>2. OpenWrt `guard` 跨重启策略对齐；<br>3. `read_file`/`search_files` 流式化（20 MB 文件读取 RSS 增量 < 1 MB）；<br>4. `miniz_oxide`/`jpeg-encoder` 改为可选依赖，OpenWrt 产物只降不增。 |
| **Stage 2：脱敏能力最大化** | `SEC-01`~`SEC-06`、`PERF-01` | 1. 补全 OpenVPN/PGP 密钥、`admin.key`/`a11y.json`、单 token URL、含 `,`/`;` 未引号密码及脱敏规则去重合并；<br>2. `RegexSet` 预筛 + 快路径落地，100 KB 文本脱敏耗时与堆分配显著下降；<br>3. `tests/redact_corpus.tsv` 正反向全绿且 Rust/Python 一致。 |
| **Stage 3：低开销高价值能力** | `P2-01`、`P2-02`、`P2-03`、`P2-04`、`P2-05`、`GAP-02` | 1. OpenWrt `ubus_call` 无 shell 运行通过；<br>2. `readonly`/限流/审计哈希链/Android `tcp_probe` 实测可用；<br>3. 打标发布 `openwrt-v0.4.*`、`pe-v0.4.*`、`android-v0.4.*`。 |
| **Stage 4：隔离拓展（仅大端）** | `P2-06`（`pty`、`ssh-jump`、分页搜索） | 确认 `--features edition-openwrt` 产物字节数与运行内存零增长后合入。 |
