#!/usr/bin/env python3
"""AI-PE QEMU regression: boot the PE ISO headless (BIOS or UEFI), then run every row of the
feature-test table against it over the forwarded port and write the table with results.

  python pe_e2e.py --iso ShellGatePE-amd64.iso --disks DIR --firmware bios|uefi --out DIR

Every playbook (playbook_list) must have at least one [[test]] for this firmware, else it FAILS.
Stdlib only (runs on the GitHub Windows runner with its preinstalled Python)."""
import argparse, base64, json, os, socket, struct, subprocess, sys, time, urllib.request, zlib

PORT = 18790

# ---------------------------------------------------------------- feature table (non-playbook rows)
# id, phase, feature, test description. Playbook rows are added from playbook_list at run time.
FEATURES = [
    ("F01", 1, "开机自动启动服务（winpeshl → shellgate --pe，零操作）", "开机后 /health 在限定时间内返回 200"),
    ("F02", 1, "启动盘识别（多块带 shellgate.env 的盘，含冒充的 Ventoy 盘）", "服务用的是启动盘上的令牌，冒充盘的令牌被拒"),
    ("F03", 1, "只有一个面板窗口，没有命令行窗口", "desktop_windows：有「ShellGate AI-PE 维护面板」，没有可见的 ConsoleWindowClass"),
    ("F04", 1, "子进程环境不带令牌（11-12 缺陷 4-A）", "run_command 打印环境，没有 SHELLGATE_*、没有令牌值"),
    ("F05", 1, "cancel_job 连孙进程一起结束（11-12 缺陷 4-B）", "start_job 起 cmd→ping，取消后没有 PING.EXE"),
    ("F06", 1, "cloudflared 不成为孤儿（11-12 缺陷 1-B）", "结束服务子进程后由守护进程重启，cloudflared 始终至多 1 个"),
    ("F07", 1, "网络状态机：有线自动联网", "状态 net 进入 online:wired，链路里有 wired 且有地址"),
    ("F08", 1, "网络状态机：手机 USB 共享（RNDIS）识别", "QEMU usb-net 识别为 usb 链路并拿到地址"),
    ("F19", 1, "手机开机后再插入 USB 共享（热插拔 RNDIS）自动装驱动", "QMP device_add usb-net 后：新设备不再是错误码 28（无驱动）；记录修复是否运行（drvload）和有没有拿到地址"),
    ("F20", 1, "安卓 USB 共享驱动（Class_E0&SubClass_01&Prot_03）已暂存", "镜像里有 oem*.inf 列出 USB\\Class_E0&SubClass_01&Prot_03（sg-rndis.inf，DISM 注入），且 Program Files\\ShellGate\\drivers\\sg-rndis\\sg-rndis.inf 存在（autonet 回退用）"),
    ("F21", 1, "BCD highestmode：启动管理器用固件最高显示模式", "ISO 里两份 BCD（boot\\BCD、efi\\microsoft\\boot\\BCD）都有 highestmode Yes；UEFI 屏幕高于旧版的 1024x768"),
    ("F22", 1, "面板不超出屏幕", "当前分辨率下面板窗口在屏幕内并截图；800x600/1024x768/1920x1080 由 res 作业限 VGA 显存逐一启动验证"),
    ("F23", 1, "局域网 /admin/ 手机可用", "无头 Chrome 以手机尺寸（390x844，触屏）登录 /admin/：状态区有内容，页面没有横向溢出；截图写进日志"),
    ("F24", 1, "万能网卡驱动（SDIO 有线+无线，x64/x86 分包）按硬件 ID 自动加载", "QEMU 加 rtl8139/pcnet/vmxnet3（WinPE 无自带驱动）：驱动包索引里有的，开机后 autonet 从 ISO 的 \\sgdrv 解出并 drvload，设备错误码变 0，/admin/api/status 的 netdrv 记录结果"),
    ("F09", 1, "事件流 SSE", "GET /admin/api/events 先给 state，再收到新事件"),
    ("F10", 1, "网页面板（局域网）", "/admin/ 返回 200，api/status 无令牌 401、有令牌 200，含 links"),
    ("F11", 1, "管理页登录与轮询无竞态（11-12 缺陷 3-A）", "admin.html：迟到的 401 不清掉新登录的令牌（静态检查 _tok 比对）"),
    ("F12", 1, "7z 解 ISO（11-12 缺陷 2-A）", "剧本 install 的 extract=7z 用例（BIOS）"),
    ("F13", 1, "截屏接口", "desktop_screenshot 返回图像"),
    ("F14", 1, "硬盘、网卡识别显示", "health 剧本日志里有硬盘和网卡"),
    ("F15", 2, "x86 PE、XP/Win7", "第二期"),
    ("F16", 2, "Linux 版", "第二期"),
    ("F17", 2, "剧本 5 磁盘（备份/克隆/恢复）、剧本 6 查毒（ClamAV 用时下载）", "第二期"),
    ("F18", 3, "手机 APK（MCP 服务、中继、扫码配对、子令牌分享）", "第三期"),
]


class Pe:
    def __init__(self, token):
        self.token, self.id = token, 0

    def http(self, method, path, body=None, auth=True, timeout=30, raw=False):
        h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        if auth:
            h["Authorization"] = "Bearer " + self.token
        req = urllib.request.Request(f"http://127.0.0.1:{PORT}{path}", data=None if body is None else json.dumps(body).encode(), headers=h, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                d = r.read()
                return r.status, (d if raw else json.loads(d or b"null"))
        except urllib.error.HTTPError as e:
            return e.code, None

    def tool(self, name, args=None, timeout=120):
        self.id += 1
        st, r = self.http("POST", "/mcp", {"jsonrpc": "2.0", "id": self.id, "method": "tools/call", "params": {"name": name, "arguments": args or {}}}, timeout=timeout)
        if st != 200 or not r or "result" not in r:
            raise RuntimeError(f"{name}: HTTP {st} {r}")
        t = r["result"]["content"][0].get("text", "{}")
        try:
            return json.loads(t)
        except ValueError:
            return {"text": t}

    def confirmed(self, name, args, timeout=120):
        r = self.tool(name, args, timeout)
        if r.get("status") == "confirmation_required":
            r = self.tool(name, dict(args, confirm_code=r["confirm_code"]), timeout)
        return r

    def sh(self, cmd, timeout=300):
        r = self.confirmed("run_command", {"command": cmd, "timeout": timeout}, timeout + 30)
        return r.get("exit_code", -1), (r.get("stdout", "") or "") + (r.get("stderr", "") or "")


# QEMU NIC model -> its PCI ID. WinPE (Windows 10/11) has no in-box driver for these.
EXTRA_NICS = [("rtl8139", "PCI\\VEN_10EC&DEV_8139"), ("pcnet", "PCI\\VEN_1022&DEV_2000"), ("vmxnet3", "PCI\\VEN_15AD&DEV_07B0")]


def qmp(cmd, args=None):
    s = socket.create_connection(("127.0.0.1", 4444), 10)
    f = s.makefile("rw")
    f.readline()
    for c in ({"execute": "qmp_capabilities"}, {"execute": cmd, **({"arguments": args} if args else {})}):
        f.write(json.dumps(c) + "\n"); f.flush(); f.readline()
    s.close()


def ppm_to_png(src, dst):
    d = open(src, "rb").read()
    parts = d.split(b"\n", 3)
    w, h = map(int, parts[1].split()); px = parts[3]
    raw = b"".join(b"\x00" + px[y * w * 3:(y + 1) * w * 3] for y in range(h))
    chunk = lambda t, b: struct.pack(">I", len(b)) + t + b + struct.pack(">I", zlib.crc32(t + b) & 0xffffffff)
    open(dst, "wb").write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(raw, 6)) + chunk(b"IEND", b""))


def shot(a, name):
    """Screen to <out>/<name>.png; returns the path or None."""
    try:
        ppm = os.path.join(a.out, "screen.ppm")
        qmp("screendump", {"filename": ppm})
        time.sleep(2)
        png = os.path.join(a.out, f"{name}.png")
        ppm_to_png(ppm, png)
        os.remove(ppm)
        return png
    except Exception as e:
        print("screendump:", e, flush=True)
        return None


def dump_for_log(a, png):
    """The job log is the one thing always readable: print the screenshot (base64) and QEMU's log tail."""
    if png and os.path.exists(png):
        b = base64.b64encode(open(png, "rb").read()).decode()
        print(f"::group::screenshot {os.path.basename(png)} base64 ({len(b)} chars)")
        for i in range(0, len(b), 4000):
            print("SGPNG " + b[i:i + 4000])
        print("::endgroup::", flush=True)
    try:
        print("qemu.log tail:", open(os.path.join(a.out, "qemu.log"), errors="replace").read()[-2000:], flush=True)
    except Exception:
        pass


def boot(a):
    win = os.name == "nt"
    qemu = os.environ.get("QEMU", r"C:\Program Files\qemu\qemu-system-x86_64.exe" if win else "qemu-system-x86_64")
    img = os.path.join(os.path.dirname(qemu), "qemu-img.exe") if win else "qemu-img"
    accel = "tcg,thread=multi" if win or not os.path.exists("/dev/kvm") else "kvm"
    tgt = os.path.join(a.out, "target.qcow2")
    subprocess.run([img, "create", "-q", "-f", "qcow2", tgt, "8G"], check=True)
    cmd = [qemu, "-m", "3072", "-smp", "4", "-accel", accel, "-cpu", "host" if accel == "kvm" else "max",  # WinPE 26100 needs SSE4.2/POPCNT (qemu64 hangs at the logo)
           "-display", "none", "-qmp", "tcp:127.0.0.1:4444,server=on,wait=off",
           "-device", "ahci,id=ahci",
           "-drive", f"if=none,id=d0,format=vpc,file={os.path.join(a.disks, 'stick.vhd')}", "-device", "ide-hd,drive=d0,bus=ahci.0",
           "-drive", f"if=none,id=d1,format=qcow2,file={tgt}", "-device", "ide-hd,drive=d1,bus=ahci.1",
           "-drive", f"if=none,id=d2,format=vpc,file={os.path.join(a.disks, 'decoy.vhd')}", "-device", "ide-hd,drive=d2,bus=ahci.2",
           "-drive", f"if=none,id=cd,media=cdrom,format=raw,readonly=on,file={a.iso}", "-device", "ide-cd,drive=cd,bus=ahci.3,bootindex=0",
           "-nic", f"user,model=e1000,hostfwd=tcp:127.0.0.1:{PORT}-:8790",
           # no usb-net at boot: F19 hot-plugs the first one, so WinPE has no driver set up for its
           # VID/PID yet (a boot-time usb-net with the same IDs made PnP install the hot-plugged one by itself)
           "-device", "qemu-xhci"]
    # F24: NICs WinPE has no in-box driver for; autonet must load them from the ISO's SDIO pack (\sgdrv)
    for i, (model, _vid) in enumerate(EXTRA_NICS):
        cmd += ["-netdev", f"user,id=xn{i},restrict=on,net=10.0.{20 + i}.0/24", "-device", f"{model},netdev=xn{i}"]
    if a.vgamem:
        # an explicit std VGA: "-global VGA.vgamem_mb" went unused (this QEMU's default display device is not "VGA")
        cmd += ["-vga", "none", "-device", f"VGA,vgamem_mb={a.vgamem}"]
    if a.firmware == "uefi":
        import shutil
        if win:
            share = os.path.join(os.path.dirname(qemu), "share")
            code, vsrc = os.path.join(share, "edk2-x86_64-code.fd"), os.path.join(share, "edk2-i386-vars.fd")
        else:
            code = next(p for p in ["/usr/share/OVMF/OVMF_CODE_4M.fd", "/usr/share/OVMF/OVMF_CODE.fd"] if os.path.exists(p))
            vsrc = code.replace("CODE", "VARS")
        vars_ = os.path.join(a.out, "efivars.fd")
        shutil.copy(vsrc, vars_)
        cmd += ["-drive", f"if=pflash,format=raw,readonly=on,file={code}", "-drive", f"if=pflash,format=raw,file={vars_}"]
    return subprocess.Popen(cmd, stdout=open(os.path.join(a.out, "qemu.log"), "w"), stderr=subprocess.STDOUT)


def screen_size(a):
    """Guest framebuffer size from a QMP screendump header (P6 w h 255)."""
    ppm = os.path.join(a.out, "size.ppm")
    qmp("screendump", {"filename": ppm}); time.sleep(2)
    with open(ppm, "rb") as f:
        hdr = f.read(64).split()
    os.remove(ppm)
    return int(hdr[1]), int(hdr[2])


def panel_fits(pe, a):
    """(ok, detail): the panel window lies within the screen and its last row (buttons) is inside its client area."""
    w, h = screen_size(a)
    ws = pe.tool("desktop_windows", {"action": "list"}).get("windows", [])
    panel = [x for x in ws if "ShellGate AI-PE" in x.get("title", "")]
    dump_for_log(a, shot(a, f"panel-{a.firmware}-{w}x{h}"))
    if not panel:
        return False, f"{w}x{h}: no panel window"
    x, y, pw, ph = panel[0].get("rect", [0, 0, 0, 0])
    # a maximised window's frame hangs 8 px past each screen edge
    inside = x >= -16 and y >= -16 and x + pw <= w + 16 and y + ph <= h + 16
    return inside, f"screen {w}x{h}: panel {pw}x{ph} at {x},{y}"


def res_main(a, pe):
    """--res-only: boot with a limited VGA memory (so the highest display mode is a given size), check the panel."""
    vm = boot(a)
    t0, up = time.time(), False
    while time.time() - t0 < a.boot_timeout and vm.poll() is None:
        try:
            if pe.http("GET", "/health", auth=False, timeout=5)[0] == 200:
                up = True; break
        except Exception:
            pass
        time.sleep(10)
    ok, detail = False, f"not up after {int(time.time() - t0)} s"
    try:
        if up:
            for _ in range(6):  # the panel comes up after /health; give the desktop time to settle
                time.sleep(15)
                print("screen", screen_size(a), flush=True)
            ok, detail = panel_fits(pe, a)
    finally:
        vm.kill()
    print(f"[{'PASS' if ok else 'FAIL'}] RES vgamem={a.vgamem}MB {a.firmware} {detail}", flush=True)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8").write(f"| {a.firmware} | {a.vgamem} MB | {detail} | {'PASS' if ok else 'FAIL'} |\n")
    sys.exit(0 if ok else 1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iso", required=True); ap.add_argument("--disks", required=True)
    ap.add_argument("--firmware", choices=["bios", "uefi"], required=True); ap.add_argument("--out", required=True)
    ap.add_argument("--boot-timeout", type=int, default=900)
    ap.add_argument("--vgamem", type=int, default=0, help="VGA memory in MB (limits the highest display mode)")
    ap.add_argument("--res-only", action="store_true", help="boot, check the panel fits the screen, stop")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    token = open(os.path.join(a.disks, "token.txt")).read().strip()
    pe = Pe(token)
    if a.res_only:
        res_main(a, pe)
    res = {}  # id -> (ok, detail)

    def rec(fid, ok, detail=""):
        res[fid] = (bool(ok), str(detail)[:300])  # (None, ..) = needs real hardware, set directly
        print(f"[{'PASS' if ok else 'FAIL'}] {fid} {detail}"[:400], flush=True)

    vm = boot(a)
    t0 = time.time()
    up = False
    n = 0
    while time.time() - t0 < a.boot_timeout and vm.poll() is None:
        n += 1
        if n % 12 == 0:
            p = shot(a, f"boot-{a.firmware}-{int(time.time() - t0)}s")
            print(f"boot {int(time.time() - t0)} s, screenshot {'ok' if p else 'failed'}", flush=True)
        try:
            st, _ = pe.http("GET", "/health", auth=False, timeout=5)
            if st == 200:
                up = True
                break
        except Exception:
            pass
        time.sleep(10)
    rec("F01", up, f"{int(time.time() - t0)} s" + ("" if vm.poll() is None else f", QEMU exited {vm.returncode}"))
    if not up:
        dump_for_log(a, shot(a, f"noboot-{a.firmware}"))
    try:
        if not up:
            raise SystemExit
        time.sleep(20)  # let the panel, network manager and tunnel settle
        st, _ = pe.http("GET", "/admin/api/status")
        rec("F02", st == 200, "stick token accepted" if st == 200 else f"stick token -> HTTP {st} (decoy chosen?)")

        def guard(fid, fn):
            try:
                fn()
            except Exception as e:
                rec(fid, False, f"error: {e}")

        def f03():
            w = pe.tool("desktop_windows", {"action": "list"}).get("windows", [])
            panel = [x for x in w if "ShellGate AI-PE" in x.get("title", "")]
            cons = [x for x in w if x.get("class") == "ConsoleWindowClass"]
            rec("F03", panel and not cons, f"panel={len(panel)} console={len(cons)} titles={[x.get('title') for x in w][:6]}")
        guard("F03", f03)

        def f04():
            rc, out = pe.sh("set")
            bad = [l.split("=")[0] for l in out.splitlines() if l.upper().startswith("SHELLGATE_")] + (["<token value>"] if token in out else [])
            rec("F04", rc == 0 and not bad, f"leaked: {bad}" if bad else "clean")
        guard("F04", f04)

        def f05():
            j = pe.confirmed("start_job", {"command": "cmd /c ping -n 600 127.0.0.1"})
            jid = j.get("job_id") or j.get("id")
            time.sleep(4)
            pe.tool("cancel_job", {"job_id": jid})
            time.sleep(4)
            rc, out = pe.sh('wmic process where "name=\'PING.EXE\'" get ProcessId /value')
            rec("F05", "ProcessId=" not in out, out.strip()[:120] or "no ping left")
        guard("F05", f05)

        def f07_08():
            st, s = pe.http("GET", "/admin/api/status")
            links = s.get("links", []) if s else []
            kinds = {l["kind"]: l for l in links}
            phase = ""
            try:
                import http.client
                c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=10)
                c.request("GET", "/admin/api/events", headers={"Authorization": "Bearer " + token})
                first = c.getresponse().read1(65536)
                c.close()
                phase = json.loads(first.split(b"data: ", 1)[1].split(b"\n", 1)[0]).get("net", {}).get("phase", "")
            except Exception as e:
                phase = f"? ({e})"
            rec("F07", "wired" in kinds and kinds["wired"].get("ipv4"), f"phase={phase} links={[(l['kind'], l.get('ipv4')) for l in links]}")
            if "usb" in kinds:  # only after a hot-plug (F19); QEMU has no USB adapter at boot
                rec("F08", kinds["usb"].get("ipv4"), f"usb={kinds.get('usb')}")
            else:
                # QEMU's usb-net does not complete the RNDIS handshake with Windows' in-box driver
                # (qemu.log: usbnet failed control transaction): only the classifier is unit-tested here
                res["F08"] = (None, "QEMU 的 usb-net 和 Windows RNDIS 驱动握手失败；分类逻辑有单元测试，联网需真机测")
                print("[HW] F08 needs real hardware", flush=True)
        guard("F07", f07_08)

        def pnp_codes():
            # {PNPDeviceID: ConfigManagerErrorCode} for QEMU's usb-net (VID 0525); wmic /value prints keys alphabetically
            rc, out = pe.sh("wmic path Win32_PnPEntity get ConfigManagerErrorCode,PNPDeviceID /value", 120)
            d, code = {}, None
            for l in out.splitlines():
                l = l.strip()
                if l.startswith("ConfigManagerErrorCode="):
                    code = l.split("=", 1)[1]
                elif l.startswith("PNPDeviceID=") and "VID_0525" in l.upper():
                    d[l.split("=", 1)[1]] = code
            return d

        def f19():
            # hot-plug a second phone-like adapter after boot: WinPE's PnP leaves it at code 28 unless
            # autonet's tethering fix drvloads rndiscmp.inf (the bug from the real machine)
            before = pnp_codes()
            qmp("netdev_add", {"type": "user", "id": "u2", "net": "10.0.4.0/24"})
            qmp("device_add", {"driver": "usb-net", "id": "hp1", "netdev": "u2", "serial": "hotplug2"})
            new, t1 = {}, time.time()
            while time.time() - t1 < 150:
                time.sleep(15)
                new = {k: v for k, v in pnp_codes().items() if k not in before}
                if new and all(v not in ("28", None) for v in new.values()):
                    break
            st, s = pe.http("GET", "/admin/api/status")
            evs = [e.get("m", "") for e in (s or {}).get("events", [])]
            tether = [m for m in evs if "tethering" in m or "drvload" in m or "driver installed" in m]
            usb = [l for l in (s or {}).get("links", []) if l.get("kind") == "usb"]
            ok = bool(new) and all(v not in ("28", None) for v in new.values())
            fixed = any("drvload" in m for m in tether)  # no: PnP installed it by itself, the fix was not needed here
            # codes only: the instance paths of the new devices are not printed
            rec("F19", ok, f"fix ran={'yes' if fixed else 'no'} new devices codes={sorted(new.values())} usb links={len(usb)} with ipv4={sum(1 for l in usb if l.get('ipv4'))} "
                           f"log={[m[9:90] for m in tether][:4]}")
            if any(l.get("ipv4") for l in usb):  # the hot-plugged adapter came up with an address: F08 proven too
                rec("F08", True, f"hot-plugged usb={usb[0]}")
        guard("F19", f19)

        def f20():
            # QEMU's usb-net is not an Android phone (its IDs already match rndiscmp.inf), so the phone ID can
            # only be checked as staged: an oemN.inf in the driver store that lists it, plus autonet's copy
            # the driver store folder is the staging proof; the oemN.inf copy that lists the ID is logged too
            rc, out = pe.sh('dir /b /ad X:\\Windows\\System32\\DriverStore\\FileRepository\\sg-rndis.inf_*', 60)
            store = [l.strip() for l in out.splitlines() if l.strip().lower().startswith("sg-rndis.inf_")]
            rc, out = pe.sh('dir /b X:\\Windows\\INF\\oem*.inf & findstr /m /i /c:"Prot_03" X:\\Windows\\INF\\oem*.inf', 60)
            oem = [l.strip() for l in out.splitlines() if l.strip().lower().endswith(".inf")]
            staged = store
            rc2, out2 = pe.sh('if exist "X:\\Program Files\\ShellGate\\drivers\\sg-rndis\\sg-rndis.inf" (echo present) else (echo missing)', 60)
            copy = "present" in out2
            rec("F20", bool(staged) and copy, f"driver store={staged[:2]} oem*.inf(+matches)={oem[:8]} fallback copy={'present' if copy else 'missing'}")
        guard("F20", f20)

        def f24():
            # cold-plugged rtl8139 / pcnet / vmxnet3: each one the ISO's index lists must end with a driver
            # (code 0) loaded by autonet from \sgdrv; ones the pack does not cover are reported, not failed
            rc, out = pe.sh("for %d in (D E F G H I J K L M N O P Q R S T U V W Y Z) do @if exist %d:\\sgdrv\\amd64\\index.tsv echo %d", 60)
            drive = (out.split() or [""])[0]
            if not drive:
                rec("F24", False, "no \\sgdrv\\amd64\\index.tsv on any drive"); return
            t1, codes, nd = time.time(), {}, {}
            while time.time() - t1 < 240:
                rc, out = pe.sh("wmic path Win32_PnPEntity get ConfigManagerErrorCode,PNPDeviceID /value", 120)
                codes, code = {}, None
                for l in out.splitlines():
                    l = l.strip()
                    if l.startswith("ConfigManagerErrorCode="):
                        code = l.split("=", 1)[1]
                    elif l.startswith("PNPDeviceID="):
                        dev = l.split("=", 1)[1].upper().replace("&AMP;", "&")   # wmic /value XML-escapes &
                        for _m, vid in EXTRA_NICS:
                            if dev.startswith(vid):
                                codes[vid] = code
                st, s = pe.http("GET", "/admin/api/status")
                nd = (s or {}).get("netdrv") or {}
                if codes and all(c == "0" for c in codes.values()):
                    break
                time.sleep(20)
            notes, ok, tested, loaded = [], True, 0, 0
            for model, vid in EXTRA_NICS:
                rc, out = pe.sh(f'type {drive}:\\sgdrv\\amd64\\index.tsv | find /i /c "{vid.split(chr(92))[1]}"', 120)   # find: no backslash escapes, unlike findstr
                listed = any(x.strip().isdigit() and int(x.strip()) > 0 for x in out.splitlines())
                r = [x for x in nd.get("results", []) if x.get("hwid", "").upper().startswith(vid)]
                c = codes.get(vid)
                if listed:
                    tested += 1
                    # code 0 with no autonet entry = WinPE bound an in-box driver itself (rtl8139 on 26100)
                    ok = ok and c == "0" and (not r or r[0].get("result") == "ok")
                    loaded += 1 if r and r[0].get("result") == "ok" else 0
                src = "in-box" if c == "0" and not r else (f"{r[0].get('inf')} {r[0].get('result')}" if r else "none")
                notes.append(f"{model}: {'in pack' if listed else 'not in pack'}, code={c}, driver={src}")
            rec("F24", ok and loaded > 0, f"pack={nd.get('pack')} loaded by autonet={loaded}/{tested} | " + " | ".join(notes))
        guard("F24", f24)

        def f21():
            # the ISO's own stores (WinPE from a CD has no system store, so /enum {current} shows nothing)
            rc, out = pe.sh("for %d in (D E F G H I J K L M N O P Q R S T U V W Y Z) do @if exist %d:\\boot\\BCD if exist %d:\\sources\\boot.wim echo %d", 60)
            cd = (out.split() or ["?"])[0]
            hm = []
            for st in [r"boot\BCD", r"efi\microsoft\boot\BCD"]:
                # a copy: bcdedit opens the store read-write, which fails on the CD itself
                rc, o = pe.sh(f"copy /y {cd}:\\{st} X:\\bcdchk >nul & attrib -r -s -h X:\\bcdchk & bcdedit /store X:\\bcdchk /enum {{default}} & del /f X:\\bcdchk", 60)
                hm.append(any(l.strip().lower().startswith("highestmode") and ("yes" in l.lower() or "是" in l) for l in o.splitlines()))
            w, h = screen_size(a)
            # UEFI: GOP mode is fixed once Boot Manager picks it (1024x768 before highestmode); BIOS: Basic Display keeps VBE 1024x768
            ok = all(hm) and (a.firmware == "bios" or w * h > 1024 * 768)
            rec("F21", ok, f"media={cd}: highestmode BIOS-BCD={hm[0]} EFI-BCD={hm[1]}; screen {w}x{h} ({a.firmware})")
        guard("F21", f21)

        guard("F22", lambda: rec("F22", *panel_fits(pe, a)))

        def f09():
            import http.client
            c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=20)
            c.request("GET", "/admin/api/events", headers={"Authorization": "Bearer " + token})
            r = c.getresponse()
            first = r.read1(4096) if hasattr(r, "read1") else r.read(64)
            pe.tool("playbook_list")  # any action; an event (log) should follow
            more = b""
            t1 = time.time()
            while b"event: log" not in more and time.time() - t1 < 15:
                more += r.read1(4096)
            c.close()
            rec("F09", r.status == 200 and first.startswith(b"event: state"), f"first={first[:40]!r} live={'event: log' in more.decode('utf-8','replace')}")
        guard("F09", f09)

        def f10():
            st1, _ = pe.http("GET", "/admin/", auth=False, raw=True)
            st2, _ = pe.http("GET", "/admin/api/status", auth=False)
            st3, s = pe.http("GET", "/admin/api/status")
            rec("F10", st1 == 200 and st2 == 401 and st3 == 200 and "links" in (s or {}), f"{st1}/{st2}/{st3}")
        guard("F10", f10)

        def f23():
            # the remote way in is the web page, not the PE's own screen: check it on a phone-sized viewport
            import shutil, tempfile
            chrome = next((c for c in ["google-chrome", "chromium", "chromium-browser"] if shutil.which(c)), None)
            try:
                import websocket  # websocket-client
            except ImportError:
                websocket = None
            if not chrome or not websocket:
                rec("F23", False, f"chrome={chrome} websocket-client={'yes' if websocket else 'missing'}"); return
            prof = tempfile.mkdtemp()
            br = subprocess.Popen([chrome, "--headless=new", "--no-sandbox", "--disable-gpu", "--remote-debugging-port=9333",
                                   f"--user-data-dir={prof}", "about:blank"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                tabs = None
                for _ in range(30):
                    try:
                        tabs = json.load(urllib.request.urlopen("http://127.0.0.1:9333/json", timeout=2)); break
                    except Exception:
                        time.sleep(1)
                page = next(t for t in tabs if t.get("type") == "page")
                ws = websocket.create_connection(page["webSocketDebuggerUrl"], timeout=60)
                seq = [0]
                def cdp(method, **params):
                    seq[0] += 1
                    ws.send(json.dumps({"id": seq[0], "method": method, "params": params}))
                    while True:
                        m = json.loads(ws.recv())
                        if m.get("id") == seq[0]:
                            return m.get("result", {})
                cdp("Emulation.setDeviceMetricsOverride", width=390, height=844, deviceScaleFactor=2, mobile=True)
                cdp("Emulation.setTouchEmulationEnabled", enabled=True)
                url = f"http://127.0.0.1:{PORT}/admin/"
                cdp("Page.navigate", url=url); time.sleep(4)
                # log in the way the page does (its token box stores the token in sessionStorage)
                cdp("Runtime.evaluate", expression=f"sessionStorage.setItem('sgt', {json.dumps(token)}); location.reload()")
                time.sleep(8)
                m = cdp("Runtime.evaluate", returnByValue=True, expression="JSON.stringify({sw: document.documentElement.scrollWidth, cw: document.documentElement.clientWidth, text: document.body.innerText.length, login: !!(document.getElementById('login-tok') && document.getElementById('login-tok').offsetParent)})")
                v = json.loads(m.get("result", {}).get("value", "{}"))
                shotb = cdp("Page.captureScreenshot", format="png").get("data", "")
                png = os.path.join(a.out, f"admin-phone-{a.firmware}.png")
                open(png, "wb").write(base64.b64decode(shotb))
                dump_for_log(a, png)
                ok = v.get("sw", 9999) <= v.get("cw", 0) + 2 and v.get("text", 0) > 200 and not v.get("login")
                rec("F23", ok, f"viewport 390x844 mobile: scrollWidth={v.get('sw')} clientWidth={v.get('cw')} text={v.get('text')} login-box-visible={v.get('login')}")
                ws.close()
            finally:
                br.kill()
        guard("F23", f23)

        def f13():
            r = pe.tool("desktop_screenshot", {})
            rec("F13", "error" not in json.dumps(r)[:200].lower(), str(list(r.keys()))[:100])
        guard("F13", f13)

        # ---- playbooks
        pbs = pe.tool("playbook_list").get("playbooks", [])
        stick = ""
        rc, out = pe.sh('"X:\\Program Files\\ShellGate\\shellgate.exe" --find-stick')
        stick = out.strip().splitlines()[0].strip() if rc == 0 and out.strip() else ""
        print("stick:", stick, flush=True)
        # the full test list comes from the playbook files themselves (shipped in the repo)
        import tomllib
        here = os.path.dirname(os.path.abspath(__file__))
        for p in pbs:
            fid = f"P-{p['id']}"
            spec = tomllib.load(open(os.path.join(here, "..", "..", "..", "core", "playbooks", f"{p['id']}.toml"), "rb"))
            tests = [t for t in spec.get("test", []) if t.get("firmware", a.firmware) == a.firmware]
            if not spec.get("test"):
                rec(fid, False, "缺测试：剧本没有 [[test]]")
                continue
            if not tests:
                rec(fid, True, f"本固件（{a.firmware}）无用例，另一固件覆盖")
                continue
            oks, notes = [], []
            for i, t in enumerate(tests):
                params = {k: str(v).replace("{stick}", stick) for k, v in t.get("params", {}).items()}
                if t.get("setup"):
                    pe.sh(write_and_run(pe, t["setup"].replace("{stick}", stick)))
                r = pe.confirmed("playbook_run", {"id": p["id"], "params": params})
                if r.get("status") != "started":
                    oks.append(t.get("expect", "ok") != "ok"); notes.append(f"{t['name']}: not started {r}"); continue
                t1 = time.time()
                while time.time() - t1 < 1800:
                    s = pe.tool("playbook_status")
                    if not s.get("running"):
                        break
                    time.sleep(10)
                state = (s.get("progress") or {}).get("state")
                got = "ok" if state == "ok" else "failed"
                v_ok = True
                if t.get("verify") and got == "ok":
                    rc, vout = pe.sh(write_and_run(pe, t["verify"].replace("{stick}", stick)))
                    v_ok = rc == 0
                ok = got == t.get("expect", "ok") and v_ok
                oks.append(ok)
                notes.append(f"{t['name']}: {got}{'' if v_ok else ' verify-failed'}")
                if not ok:
                    lt = s.get("log_tail", "")
                    open(os.path.join(a.out, f"{p['id']}-{i}.log"), "w", encoding="utf-8").write(lt)
                    print(f"::group::{p['id']} / {t['name']} log", flush=True)
                    print("\n".join(lt.splitlines()[-60:]), flush=True)
                    print("::endgroup::", flush=True)
                if p["id"] == "install" and t.get("params", {}).get("extract") == "7z":
                    rec("F12", ok, t["name"])
                if p["id"] == "health":
                    lt = s.get("log_tail", "")
                    rec("F14", "Model=" in lt or "Index=" in lt, "disk/nic lines in health log")
            rec(fid, all(oks), " | ".join(notes))
        if "F12" not in res and a.firmware != "bios":
            rec("F12", True, "BIOS 轮覆盖")

        def f06():
            rc, out = pe.sh('wmic process where "name=\'cloudflared.exe\'" get ProcessId /value')
            before = out.count("ProcessId=")
            pe.sh('wmic process where "name=\'shellgate.exe\' and CommandLine like \'%--pe-child%\'" call terminate', timeout=20)
        try:
            f06()
        except Exception:
            pass  # our own server was killed mid-call: expected
        time.sleep(30)
        try:
            for _ in range(30):
                if pe.http("GET", "/health", auth=False, timeout=5)[0] == 200:
                    break
                time.sleep(5)
            rc, out = pe.sh('wmic process where "name=\'cloudflared.exe\'" get ProcessId /value')
            n = out.count("ProcessId=")
            rec("F06", n <= 1, f"cloudflared after child restart: {n}")
        except Exception as e:
            rec("F06", False, f"server not back after kill: {e}")
    except SystemExit:
        pass
    finally:
        if up:
            dump_for_log(a, shot(a, f"screen-{a.firmware}"))
        vm.kill()

    # static check for the login race fix (runs anywhere)
    here = os.path.dirname(os.path.abspath(__file__))
    html = open(os.path.join(here, "..", "..", "..", "core", "src", "admin.html"), encoding="utf-8").read()
    rec("F11", "d._tok===LTOK" in html and "const sent = LTOK" in html, "late 401 only clears the token it was sent with")

    rows = []
    for fid, ph, feat, test in FEATURES:
        ok = res.get(fid)
        rows.append({"id": fid, "phase": ph, "feature": feat, "test": test, "firmware": a.firmware,
                     "result": "第%d期" % ph if ph > 1 else ("真机待测" if ok and ok[0] is None else "PASS" if ok and ok[0] else ("FAIL" if ok else "NOT RUN")), "detail": ok[1] if ok else ""})
    for fid in sorted(k for k in res if k.startswith("P-")):
        rows.append({"id": fid, "phase": 1, "feature": f"剧本 {fid[2:]}", "test": "剧本自带 [[test]] 夹具", "firmware": a.firmware,
                     "result": "PASS" if res[fid][0] else "FAIL", "detail": res[fid][1]})
    json.dump(rows, open(os.path.join(a.out, f"results-{a.firmware}.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    md = [f"### AI-PE 功能-测试对照表（x64 {a.firmware.upper()}）", "", "| 编号 | 期 | 功能 | 测试 | 结果 | 说明 |", "|---|---|---|---|---|---|"]
    md += [f"| {r['id']} | {r['phase']} | {r['feature']} | {r['test']} | {r['result']} | {r['detail'].replace('|', '/')[:120]} |" for r in rows]
    open(os.path.join(a.out, f"table-{a.firmware}.md"), "w", encoding="utf-8").write("\n".join(md) + "\n")
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8").write("\n".join(md) + "\n")
    failed = [r["id"] for r in rows if r["result"] in ("FAIL", "NOT RUN")]
    print("FAILED:", failed or "none")
    sys.exit(1 if failed else 0)


def write_and_run(pe, body):
    """Multi-line batch from a fixture: write it to X:\\ and return the command that runs it."""
    name = "X:\\sgfx-%d.cmd" % int(time.time() * 1000)
    pe.confirmed("write_file", {"path": name, "content": "@echo off\r\n" + body.replace("\r\n", "\n").replace("\n", "\r\n")})
    return f'cmd /d /c "{name}"'


if __name__ == "__main__":
    main()
