#!/usr/bin/env bash
# Emulator end-to-end test, run by android.yml (the emulator runner executes each script line
# in its own shell, so the whole test lives here).
set -euxo pipefail
P=io.shellgate.app
adb install -r dist/test-debug.apk
adb shell pm grant $P android.permission.POST_NOTIFICATIONS || true
adb shell am start -n $P/.MainActivity
for i in $(seq 1 30); do adb shell run-as $P test -s files/logs/admin.key && break; sleep 1; done
adb forward tcp:18790 tcp:8790
adb forward tcp:18791 tcp:8791
curl -sf http://127.0.0.1:18790/health; echo
adb shell run-as $P cat files/logs/shellgate.log | sed -E 's/k=[0-9a-f]+/k=<key>/' | tail -20

TOKEN=$(adb shell run-as $P cat files/shellgate.env | tr -d '\r' | sed -n 's/^\(SHELLGATE_\)\{0,1\}[Tt][Oo][Kk][Ee][Nn]=//p' | tail -1)
test ${#TOKEN} -ge 32
KEY=$(adb shell run-as $P cat files/logs/admin.key | tr -d '\r')
curl -sf -H "x-admin-key: $KEY" http://127.0.0.1:18791/api/status | head -c 600; echo
# admin page refuses requests without the key
test "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:18791/api/status)" != 200

# assert a pattern is absent ("! grep" does not trip set -e, so spell it out)
absent() { if grep -q "$@"; then echo "UNEXPECTED: a forbidden pattern was found"; exit 1; fi; }
mcp() {
  curl -sf -H "Authorization: Bearer $TOKEN" -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' \
    http://127.0.0.1:18790/mcp \
    -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"$1\",\"arguments\":$2}}"
  echo
}
# MCP without the token is refused
test "$(curl -s -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:18790/mcp -d '{}')" = 401
out=$(mcp run_command '{"command":"id; uname -m; getprop ro.build.version.release; echo HOME=$HOME"}'); echo "$out"
echo "$out" | grep -q 'u0_a'
mcp connection_info '{}'

# --- 0.4.1+ checks: new tools, secrets stay on the device, confirm gate, loopback only ---
out=$(mcp tcp_probe '{"host":"127.0.0.1","port":8790,"count":3,"interval_ms":0}'); echo "$out"
echo "$out" | grep -q '"loss_pct\\*":0'
out=$(mcp dns_lookup '{"host":"www.cloudflare.com"}'); echo "$out" | head -c 300; echo
echo "$out" | grep -q '"count'
# the server's token is not in a child process's environment
out=$(mcp run_command '{"command":"env | cut -d= -f1"}'); echo "$out" | head -c 600; echo
absent -e 'SHELLGATE_TOKEN' <<<"$out"
absent -e 'TUNNEL_TOKEN' <<<"$out"
# a dangerous command answers confirmation_required and does not run
adb shell run-as $P mkdir -p files/sgtest
out=$(mcp run_command '{"command":"rm -rf $HOME/sgtest"}'); echo "$out" | head -c 400; echo
echo "$out" | grep -q 'confirmation_required'
adb shell run-as $P test -d files/sgtest
# credentials passed as tool arguments never reach the audit log or the answer
mcp http_request "{\"url\":\"http://127.0.0.1:8790/health\",\"headers\":{\"Authorization\":\"Bearer $TOKEN\",\"X-Admin-Key\":\"$KEY\"},\"body\":\"pw=$TOKEN\"}" > /dev/null
mcp ssh_exec "{\"host\":\"127.0.0.1\",\"port\":1,\"command\":\"true\",\"password\":\"ci-ssh-pass-$TOKEN\",\"timeout_s\":3}" > /dev/null || true
PAIR=$(mcp adb_pair '{"host":"127.0.0.1","port":1,"code":"493817","timeout_s":5}' || true)
# the host key must be created inside the app sandbox (no hard links on Android), so the call
# gets as far as the network and fails on the closed port
absent -e 'Permission denied' <<<"$PAIR"
adb shell run-as $P test -s files/logs/adb/adbkey
adb shell run-as $P test -s files/logs/adb/adbkey.pub
AUD=$(adb shell run-as $P cat files/logs/audit.jsonl | tr -d '\r')
echo "audit entries: $(wc -l <<<"$AUD")"
absent -F "$TOKEN" <<<"$AUD"
absent -F "$KEY" <<<"$AUD"
absent -e '493817' <<<"$AUD"
echo "secrets stay out of the audit log"
# lan_scan answers with the mDNS ADB field
mcp lan_scan '{"targets":"10.0.2.2","ports":"5037","mdns":true}' | grep -q 'adb_services'
mcp lan_scan '{"targets":"10.0.2.2-3","ports":"53,5037"}'
out=$(mcp http_request '{"url":"https://www.cloudflare.com/cdn-cgi/trace","max_bytes":200}'); echo "$out"
echo "$out" | grep -q 'fl='

# WebView admin page loads over loopback http (network security config allows only 127.0.0.1)
LOGCAT=$(adb logcat -d || true)
absent -e 'ERR_CLEARTEXT_NOT_PERMITTED' <<<"$LOGCAT"

# ---- the three nested listen modes: 本机 (local) ⊂ 本机+局域网 (lan) ⊂ 本机+局域网+隧道 (tunnel) ----
LIB=$(adb shell pm dump $P | tr -d '\r' | sed -n 's/^ *legacyNativeLibraryDir=//p' | head -1)/x86_64
adb shell run-as $P "$LIB/libcloudflared.so" --version
LANIP=$(curl -sf -H "x-admin-key: $KEY" http://127.0.0.1:18791/api/status | grep -o '"lan_ip":"[0-9.]*"' | cut -d'"' -f4)
echo "lan_ip=$LANIP"
test -n "$LANIP"
status() { curl -sf -H "x-admin-key: $KEY" http://127.0.0.1:18791/api/status; }
restart_sg() {
  curl -sf -X POST -H "x-admin-key: $KEY" http://127.0.0.1:18791/api/restart; echo
  sleep 4
  for i in $(seq 1 20); do curl -sf http://127.0.0.1:18790/health && break; sleep 1; done; echo
}
setnet() {  # $1 = JSON body for /api/settings
  curl -sf -X POST -H "x-admin-key: $KEY" -H 'content-type: application/json' http://127.0.0.1:18791/api/settings -d "$1"; echo
  restart_sg
}
probe() {  # $1 = host; prints how many of 2 connects to :8790 succeeded
  mcp tcp_probe "{\"host\":\"$1\",\"port\":8790,\"count\":2,\"interval_ms\":0,\"timeout_ms\":1000}" | grep -o '"ok\\*":[0-9]' | head -1 | grep -o '[0-9]$'
}
HAVE_NC=; adb shell 'toybox nc --help' >/dev/null 2>&1 && HAVE_NC=1
http_lan() {  # $1 = request head; prints the status line seen from the Wi-Fi address
  # keep nc's stdin open for a moment so it does not close before the reply arrives; retry a flaky empty read
  local r
  for t in 1 2 3; do
    r=$(mcp run_command "{\"command\":\"(printf '$1\\\\r\\\\nHost: x\\\\r\\\\n\\\\r\\\\n'; sleep 2) | toybox nc -w 3 $LANIP 8790 | head -1\"}")
    grep -q 'HTTP/1' <<<"$r" && break
    sleep 1
  done
  echo "$r"
}
lan_http_checks() {  # /mcp needs the token from the LAN; /admin opens for LAN, 404s tunneled requests
  if [ -z "$HAVE_NC" ]; then echo "::warning::toybox nc missing; skipped the HTTP checks over the Wi-Fi address"; return; fi
  R=$(http_lan 'POST /mcp HTTP/1.0'); echo "$R" | head -c 300; echo
  grep -q ' 401' <<<"$R"
  R=$(http_lan 'GET /admin/ HTTP/1.0'); echo "$R" | head -c 300; echo
  grep -q ' 200\| 30[1278]' <<<"$R"
  R=$(http_lan 'GET /admin/ HTTP/1.0\\r\\ncf-ray: 1-SJC'); echo "$R" | head -c 300; echo
  grep -q ' 404' <<<"$R"
}
no_cloudflared() { if adb shell "run-as $P pgrep -f '[l]ibcloudflared[.]so'" >/dev/null 2>&1; then echo "UNEXPECTED: cloudflared running"; exit 1; fi; }

# mode 1 本机: loopback only, the Wi-Fi address refuses, no tunnel
setnet '{"net":"local","tunnel_token":"","tunnel_protocol":"auto"}'
status | grep -q '"net":"local"'
test "$(probe 127.0.0.1)" = 2
test "$(probe "$LANIP")" = 0
no_cloudflared
echo "mode 1 本机: 127.0.0.1 yes, $LANIP no"

# mode 2 本机+局域网: loopback and the Wi-Fi address, still no tunnel
setnet '{"net":"lan"}'
ST=$(status); echo "$ST" | grep -o '"net":"[^"]*"\|"lan_url":"[^"]*"'
echo "$ST" | grep -q '"net":"lan"'
echo "$ST" | grep -q '"lan_url":"http://'"$LANIP"':8790/mcp"'
test "$(probe 127.0.0.1)" = 2
test "$(probe "$LANIP")" = 2
lan_http_checks
no_cloudflared
echo "mode 2 本机+局域网: 127.0.0.1 yes, $LANIP yes, no tunnel"

# mode 3 本机+局域网+隧道: loopback, the Wi-Fi address, and a public tunnel.
# The supervised tunnel gets a token-shaped value Cloudflare rejects (built here so no token-like
# literal is committed): this proves supervision and the http2 fallback. Public reachability is
# proven with a quick tunnel to the same port, since CI has no Cloudflare account.
FAKE=$(printf '{"a":"ci-%s"}' not-a-real-tunnel | base64 | tr -d '=\n')
setnet "{\"net\":\"tunnel\",\"tunnel_token\":\"$FAKE\"}"
ST=$(status); echo "$ST" | grep -o '"net":"[^"]*"\|"lan_url":"[^"]*"'
echo "$ST" | grep -q '"net":"tunnel"'
echo "$ST" | grep -q '"lan_url":"http://'"$LANIP"':8790/mcp"'
test "$(probe 127.0.0.1)" = 2
test "$(probe "$LANIP")" = 2
lan_http_checks
echo "mode 3 本机+局域网+隧道: 127.0.0.1 yes, $LANIP yes"
# trycloudflare.com rate-limits shared CI IPs (HTTP 429); retry, and only skip the public leg on a 429
# stdin must be closed too, or adb shell waits for the background process forever
URL=; LIMITED=
for attempt in 1 2 3; do
  adb shell run-as $P pkill -f 'libcloudflared.so tunnel --no-autoupdate --url' || true
  timeout 20 adb shell "run-as $P sh -c 'cd files && nohup $LIB/libcloudflared.so tunnel --no-autoupdate --url http://127.0.0.1:8790 < /dev/null > logs/quick.log 2>&1 &'" || true
  LIMITED=
  for i in $(seq 1 30); do
    QLOG=$(adb shell run-as $P cat files/logs/quick.log || true)
    URL=$(grep -o 'https://[a-z0-9-]*\.trycloudflare\.com' <<<"$QLOG" | head -1 || true)
    [ -n "$URL" ] && break
    grep -q 'status 429' <<<"$QLOG" && { LIMITED=1; break; }
    sleep 2
  done
  [ -n "$URL" ] && break
  sleep $((attempt * 20))
done
adb shell run-as $P cat files/logs/quick.log | tail -12
if [ -z "$URL" ] && [ -n "$LIMITED" ]; then
  echo "::warning::trycloudflare.com rate-limited this runner (429); public tunnel leg skipped"
else
  test -n "$URL"
  ok=
  for i in $(seq 1 20); do curl -sf "$URL/health" && { ok=1; break; }; sleep 3; done
  test -n "$ok"; echo
  # through the tunnel, MCP still needs the token, and the admin page (mounted in this mode) 404s
  test "$(curl -s -o /dev/null -w '%{http_code}' -X POST "$URL/mcp" -d '{}')" = 401
  test "$(curl -s -o /dev/null -w '%{http_code}' "$URL/admin/")" = 404
  echo "mode 3 本机+局域网+隧道: public tunnel yes (/mcp 401 without token, /admin 404)"
fi
adb shell run-as $P pkill -f 'libcloudflared.so tunnel --no-autoupdate --url' || true
ok=
for i in $(seq 1 60); do
  adb shell run-as $P cat files/shellgate.env | tr -d '\r' | grep -q '^tunnel_protocol=http2' && { ok=1; break; }; sleep 3
done
adb shell run-as $P cat files/logs/shellgate.log | grep -iE 'tunnel mode|LAN:' | tail -8
test -n "$ok"; echo "watchdog switched the supervised tunnel to http2"
status | grep -o '"protocol":"[a-z0-9]*"'

# migration: an old combined value and an old loopback host land on mode 3 listening on 0.0.0.0
adb shell run-as $P sh -c "'sed -i -E \"s/^(SHELLGATE_)?[Nn][Ee][Tt]=.*/net=lan+tunnel/\" files/shellgate.env; echo host=127.0.0.1 >> files/shellgate.env'"
adb shell run-as $P cat files/shellgate.env | tr -d '\r' | grep -E '^(net|host)='
restart_sg
adb shell run-as $P cat files/shellgate.env | tr -d '\r' | grep -E '^(net|host)='
adb shell run-as $P cat files/shellgate.env | tr -d '\r' | grep -q '^net=tunnel$'
status | grep -q '"net":"tunnel"'
test "$(probe "$LANIP")" = 2
adb shell run-as $P sh -c "'sed -i \"/^host=127.0.0.1\$/d\" files/shellgate.env'"
echo "old net=lan+tunnel migrated to net=tunnel"

# back to mode 1
curl -sf -X POST -H "x-admin-key: $KEY" -H 'content-type: application/json' http://127.0.0.1:18791/api/settings \
  -d '{"net":"local","tunnel_token":"","tunnel_protocol":"auto"}'; echo

# settings + restart from the admin API: the process re-execs in place and comes back
curl -sf -X POST -H "x-admin-key: $KEY" http://127.0.0.1:18791/api/restart; echo
sleep 4
curl -sf http://127.0.0.1:18790/health; echo
# service survives the activity being closed
adb shell am force-stop com.android.settings || true
adb shell input keyevent 3
sleep 3
curl -sf http://127.0.0.1:18790/health; echo
echo ALL OK

# ---- benchmark (perf-* branches only): this build, then the v0.4.2 release APK on the same emulator ----
if [[ "${GITHUB_REF_NAME:-}" == perf-* ]]; then
  set +x
  appsh() {  # run a command in the app's data dir (run-as for the debuggable build, root for the release APK)
    if [ -n "${SG_ADB_ROOT:-}" ]; then adb shell "cd /data/data/$P && $1"; else adb shell run-as $P sh -c "'$1'"; fi
  }
  bench_app() {  # $1 = label
    appsh 'grep -q ^max_output_bytes= files/shellgate.env || echo max_output_bytes=4000000 >> files/shellgate.env'
    local k; k=$(appsh 'cat files/logs/admin.key' | tr -d '\r')
    curl -sf -X POST -H "x-admin-key: $k" http://127.0.0.1:18791/api/restart >/dev/null; sleep 5
    for i in $(seq 1 20); do curl -sf http://127.0.0.1:18790/health >/dev/null && break; sleep 1; done
    appsh 'cat files/shellgate.env' | tr -d '\r' | sed -n 's/^\(SHELLGATE_\)\{0,1\}[Tt][Oo][Kk][Ee][Nn]=//p' | tail -1 \
      | python3 bench/bench.py --adb $P --port 18790 --idle 30 --n 100 --json "bench-android-$1.json" > /dev/null
    echo "bench $1: $(cat bench-android-$1.json)"
  }
  bench_app new
  APKSIZE_NEW=$(stat -c %s dist/shellgate-android-*.apk); echo "apk new bytes: $APKSIZE_NEW"
  curl -fsSL -o /tmp/base.apk https://github.com/lovexy-me/shellgate-mcp/releases/download/v0.4.2/shellgate-android-0.4.2.apk
  echo "apk base bytes: $(stat -c %s /tmp/base.apk)"
  adb uninstall $P >/dev/null
  adb install /tmp/base.apk >/dev/null
  adb root >/dev/null; sleep 3; adb wait-for-device; export SG_ADB_ROOT=1
  adb forward tcp:18790 tcp:8790; adb forward tcp:18791 tcp:8791
  adb shell pm grant $P android.permission.POST_NOTIFICATIONS || true
  adb shell am start -n $P/.MainActivity >/dev/null
  for i in $(seq 1 30); do appsh 'test -s files/logs/admin.key' && break; sleep 1; done
  sleep 3
  bench_app base
fi
