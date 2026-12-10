# U 盘丢了怎么办（作废说明）

U 盘上的 `shellgate\shellgate.env` 里有三样东西：访问令牌、Cloudflare 隧道令牌、公网地址；配置过的话还有 Wi-Fi 密码。捡到 U 盘的人插上就能让它上线，所以丢了要尽快作废下面这几样。平时使用不需要任何额外步骤。

按顺序做（大约 10 分钟）：

1. **作废隧道（最要紧）**
   Cloudflare 控制台 → Zero Trust → Networks → Tunnels → 找到 U 盘用的隧道 → 删除该隧道，或者对它执行「Refresh token」。
   做完后，旧 U 盘再也连不上你的公网地址；用了同一份配置装过 ShellGate 的电脑也会一起断开（见第 4 步）。
2. **换公网地址的路由（可选）**
   如果你担心有人在旧地址上冒充，把这个公网主机名改挂到新隧道上，或者干脆换一个主机名。
3. **换访问令牌**
   在新 U 盘的 `shellgate\shellgate.env` 里写入新的 `token=`（`shellgate --gen-token` 可生成），再把 AI 客户端里的令牌一起换掉。旧令牌只在旧 U 盘上的程序里有效，第 1 步做完它就碰不到你的 AI 了。
4. **装机时放入 ShellGate 的电脑**
   「装系统」剧本会把同一份配置放到新装系统的 `C:\ProgramData\shellgate\`，并注册成服务。第 1 步后这些电脑也会离线。需要它们继续在线的，把新配置复制过去，再执行 `sc stop shellgate` 和 `sc start shellgate`。
5. **Wi-Fi**
   如果在面板里保存过 Wi-Fi 密码（`wifi_psk=`），把那个 Wi-Fi 的密码也改掉。
6. **重做 U 盘**
   照旧做一块新盘：把 ISO 拷进去，再放入新的 `shellgate\shellgate.env`。

不需要做的：
- 手机和 AI 端不用重新配对。第一期没有子令牌；第三期加入子令牌后，在这一步一并作废即可。
- U 盘上的程序和日志不含你电脑上的数据。剧本备份（`backup\*.wim`）除外：如果你做过备份，那份备份也随 U 盘丢了，请自行评估。
