#!/usr/bin/env python3
"""ShellGate micro-benchmark: size, startup, idle RSS/threads/CPU/wakeups, tool latency and
throughput, and redaction of a 1 MB output. Linux/Android (procfs). No secrets: the token is
random per run and never printed.

  bench.py --bin ./shellgate [--idle 30] [--n 200] [--json out.json]
  bench.py --url http://127.0.0.1:18790 --token-file f --pid-cmd "adb shell pidof ..."  (remote)
"""
import argparse, http.client, json, os, random, secrets, shutil, statistics, subprocess, sys, tempfile, time

def gen_log(path, size=1 << 20, seed=7):
    """A realistic mixed log: mostly plain lines, some with private/public IPs, MACs, key=value
    secrets and tokens (all fake), so every redaction rule has work to do."""
    r = random.Random(seed)
    words = "kernel netifd dnsmasq hostapd odhcpd procd uhttpd dropbear firewall wlan0 br-lan eth0 started stopped link up down retry ok".split()
    out, n = [], 0
    while n < size:
        k = r.random()
        ts = f"Mon Dec  7 10:{r.randint(0,59):02d}:{r.randint(0,59):02d} 2026"
        if k < 0.70:
            line = f"{ts} daemon.info {r.choice(words)}[{r.randint(100,9999)}]: " + " ".join(r.choice(words) for _ in range(8))
        elif k < 0.80:
            line = f"{ts} dnsmasq-dhcp: DHCPACK(br-lan) 192.168.1.{r.randint(2,250)} 02:42:ac:{r.randint(16,99)}:{r.randint(10,99)}:{r.randint(10,99)} host{r.randint(1,99)}"
        elif k < 0.88:
            line = f"{ts} pppoe: local IP address 203.0.113.{r.randint(1,250)} remote 198.51.100.{r.randint(1,250)} peer 8.{r.randint(1,250)}.{r.randint(1,250)}.{r.randint(1,250)}"
        elif k < 0.94:
            line = f"{ts} app: config password=Fake{r.randint(10**8,10**9)}pw token=abc{r.randint(10**8,10**9)}def"
        elif k < 0.97:
            line = f"{ts} curl -H 'Authorization: Bearer fakefakefake{r.randint(10**8,10**9)}' https://api.example.org/v1"
        else:
            line = f"{ts} ip -6 addr: inet6 2001:db8:{r.randint(1,9999):x}::{r.randint(1,9999):x}/64 scope global"
        out.append(line); n += len(line) + 1
    open(path, "w").write("\n".join(out) + "\n")

class Client:
    def __init__(self, host, port, token):
        self.c = http.client.HTTPConnection(host, port, timeout=120); self.token = token; self.id = 0
    def call(self, name, args):
        self.id += 1
        body = json.dumps({"jsonrpc": "2.0", "id": self.id, "method": "tools/call", "params": {"name": name, "arguments": args}})
        self.c.request("POST", "/mcp", body, {"Authorization": "Bearer " + self.token, "content-type": "application/json",
                                             "accept": "application/json, text/event-stream"})
        r = self.c.getresponse(); d = r.read()
        if r.status != 200: raise RuntimeError(f"{name}: HTTP {r.status}")
        return d

def proc_stats(pid):
    tasks = os.listdir(f"/proc/{pid}/task")
    st = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
    cpu = int(st[11]) + int(st[12])  # utime + stime, clock ticks (all threads)
    sw = 0
    for t in tasks:
        for l in open(f"/proc/{pid}/task/{t}/status"):
            if l.startswith(("voluntary_ctxt_switches", "nonvoluntary_ctxt_switches")): sw += int(l.split()[1])
    st2 = open(f"/proc/{pid}/status").read().splitlines()
    rss = next(int(l.split()[1]) for l in st2 if l.startswith("VmRSS"))
    hwm = next(int(l.split()[1]) for l in st2 if l.startswith("VmHWM"))
    return {"threads": len(tasks), "cpu_ticks": cpu, "switches": sw, "rss_kb": rss, "hwm_kb": hwm}

def wait_health(host, port, t0, limit=20):
    while time.time() - t0 < limit:
        try:
            c = http.client.HTTPConnection(host, port, timeout=1); c.request("GET", "/health")
            if c.getresponse().status == 200: return time.time() - t0
        except OSError: pass
        time.sleep(0.002)
    raise RuntimeError("no /health")

def pct(xs, p): xs = sorted(xs); return xs[min(len(xs) - 1, int(len(xs) * p))]

def bench(c, logf, n, smallf):
    res = {}
    for name, args in [("run_command", {"command": "true"}), ("read_file", {"path": smallf})]:
        c.call(name, args)
        lat = []
        for _ in range(n):
            t = time.perf_counter(); c.call(name, args); lat.append((time.perf_counter() - t) * 1000)
        tot = sum(lat) / 1000
        res[name] = {"p50_ms": round(statistics.median(lat), 3), "p95_ms": round(pct(lat, .95), 3), "rps": round(n / tot, 1)}
    lat = []
    for _ in range(5):
        t = time.perf_counter(); d = c.call("run_command", {"command": f"cat {logf}"}); lat.append((time.perf_counter() - t) * 1000)
    res["cat_1mb_redacted"] = {"p50_ms": round(statistics.median(lat), 1), "resp_bytes": len(d)}
    return res

def adb_stats(pkg, pid):
    """proc_stats over adb (run-as: the app's own process)."""
    # a release APK is not debuggable: run-as fails, so the caller runs `adb root` and sets SG_ADB_ROOT=1
    if os.environ.get("SG_ADB_ROOT"):
        sh = lambda c: subprocess.run(["adb", "shell", f"sh -c '{c}'"], capture_output=True, text=True).stdout
    else:
        sh = lambda c: subprocess.run(["adb", "shell", f"run-as {pkg} sh -c '{c}'"], capture_output=True, text=True).stdout
    out = sh(f"cat /proc/{pid}/stat; for t in /proc/{pid}/task/*; do grep ctxt_switches $t/status; done; grep -E \"VmRSS|VmHWM\" /proc/{pid}/status; ls /proc/{pid}/task | wc -l")
    lines = out.strip().splitlines()
    st = lines[0].rsplit(")", 1)[1].split()
    sw = sum(int(l.split()[1]) for l in lines if "ctxt_switches" in l)
    rss = next(int(l.split()[1]) for l in lines if l.startswith("VmRSS"))
    hwm = next(int(l.split()[1]) for l in lines if l.startswith("VmHWM"))
    return {"threads": int(lines[-1]), "cpu_ticks": int(st[11]) + int(st[12]), "switches": sw, "rss_kb": rss, "hwm_kb": hwm}

def remote(o):
    """Android: the server already runs in the app; the token is read from stdin (never printed)."""
    token = sys.stdin.readline().strip()
    pid = subprocess.run(["adb", "shell", "pidof libshellgate.so"], capture_output=True, text=True).stdout.split()[0]
    d = tempfile.mkdtemp(prefix="sgbench-"); logf = os.path.join(d, "big.log"); gen_log(logf)
    subprocess.run(["adb", "push", logf, "/data/local/tmp/sgbench.log"], capture_output=True); subprocess.run(["adb", "shell", "chmod 644 /data/local/tmp/sgbench.log"])
    c = Client("127.0.0.1", o.port, token)
    home = json.loads(json.loads(c.call("run_command", {"command": "echo $HOME"}))["result"]["content"][0]["text"])["stdout"].strip()
    c.call("run_command", {"command": "for i in $(seq 100); do echo hello; done > $HOME/sgbench-small.txt"})
    res = {}
    time.sleep(3)
    s0 = adb_stats(o.adb, pid); time.sleep(o.idle); s1 = adb_stats(o.adb, pid)
    res["idle"] = {"rss_kb": s1["rss_kb"], "threads": s1["threads"],
                   "cpu_ms_per_min": round((s1["cpu_ticks"] - s0["cpu_ticks"]) * 10 * 60 / o.idle, 1),
                   "wakeups_per_min": round((s1["switches"] - s0["switches"]) * 60 / o.idle, 1)}
    res.update(bench(c, "/data/local/tmp/sgbench.log", o.n, home + "/sgbench-small.txt"))
    ps = adb_stats(o.adb, pid); res["rss_after_load_kb"] = ps["rss_kb"]; res["peak_rss_kb"] = ps["hwm_kb"]
    c.call("run_command", {"command": "rm -f $HOME/sgbench-small.txt"})
    print(json.dumps(res, indent=1))
    if o.json: open(o.json, "w").write(json.dumps(res))

def main():
    a = argparse.ArgumentParser()
    a.add_argument("--bin"); a.add_argument("--idle", type=int, default=30); a.add_argument("--n", type=int, default=200)
    a.add_argument("--json"); a.add_argument("--port", type=int, default=18790); a.add_argument("--wrap", default="")
    a.add_argument("--redact", default="1"); a.add_argument("--adb", help="Android package: bench the running app over adb forward")
    o = a.parse_args()
    if o.adb:
        return remote(o)
    d = tempfile.mkdtemp(prefix="sgbench-"); token = secrets.token_hex(32)
    logf = os.path.join(d, "big.log"); gen_log(logf)
    smallf = os.path.join(d, "small.txt"); open(smallf, "w").write("hello\n" * 100)
    env = os.path.join(d, "shellgate.env")
    open(env, "w").write(f"SHELLGATE_TOKEN={token}\nSHELLGATE_PORT={o.port}\nSHELLGATE_ADMIN_PORT=0\nSHELLGATE_NET=local\n"
                         f"SHELLGATE_STATE_DIR={d}\nSHELLGATE_ALLOWED_DIRS={d},/tmp\nSHELLGATE_REDACT={o.redact}\nSHELLGATE_MAX_OUTPUT_BYTES=4000000\n")
    os.chmod(env, 0o600)
    res = {"bin_bytes": os.path.getsize(o.bin)}
    cmd = (o.wrap.split() if o.wrap else []) + [o.bin, "--env-file", env]
    starts = []
    for i in range(3):
        t0 = time.time(); p = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=open(os.path.join(d, "err.log"), "w"), env={"PATH": os.environ["PATH"], "HOME": d})
        starts.append(wait_health("127.0.0.1", o.port, t0) * 1000)
        if i < 2: p.terminate(); p.wait()
    res["startup_ms"] = round(statistics.median(starts), 1)
    pid = p.pid
    if o.wrap:  # qemu-user: the server is the same pid
        pass
    time.sleep(3)
    s0 = proc_stats(pid); time.sleep(o.idle); s1 = proc_stats(pid)
    hz = os.sysconf("SC_CLK_TCK")
    res["idle"] = {"rss_kb": s1["rss_kb"], "threads": s1["threads"],
                   "cpu_ms_per_min": round((s1["cpu_ticks"] - s0["cpu_ticks"]) * 1000 / hz * 60 / o.idle, 1),
                   "wakeups_per_min": round((s1["switches"] - s0["switches"]) * 60 / o.idle, 1)}
    c = Client("127.0.0.1", o.port, token)
    res.update(bench(c, logf, o.n, smallf))
    ps = proc_stats(pid); res["rss_after_load_kb"] = ps["rss_kb"]; res["peak_rss_kb"] = ps["hwm_kb"]
    p.terminate(); p.wait(); shutil.rmtree(d, ignore_errors=True)
    print(json.dumps(res, indent=1))
    if o.json: open(o.json, "w").write(json.dumps(res))

if __name__ == "__main__":
    main()
