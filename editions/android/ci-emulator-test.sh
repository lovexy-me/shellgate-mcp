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

# cloudflared runs on Android and reaches Cloudflare: quick tunnel to the MCP port
LIB=$(adb shell pm dump $P | tr -d '\r' | sed -n 's/^ *legacyNativeLibraryDir=//p' | head -1)/x86_64
adb shell run-as $P "$LIB/libcloudflared.so" --version
# stdin must be closed too, or adb shell waits for the background process forever
# trycloudflare.com rate-limits shared CI IPs (HTTP 429); retry, and only skip the public leg on a 429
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
  echo "::warning::trycloudflare.com rate-limited this runner (429); public quick-tunnel leg skipped"
else
  test -n "$URL"
  ok=
  for i in $(seq 1 20); do curl -sf "$URL/health" && { ok=1; break; }; sleep 3; done
  test -n "$ok"; echo; echo "quick tunnel from Android works"
  # through the tunnel, MCP still needs the token
  test "$(curl -s -o /dev/null -w '%{http_code}' -X POST "$URL/mcp" -d '{}')" = 401
  # the admin page is never served through the tunnel
  test "$(curl -s -o /dev/null -w '%{http_code}' "$URL/admin/")" = 404
fi
adb shell run-as $P pkill -f 'libcloudflared.so tunnel --no-autoupdate --url' || true

# WebView admin page loads over loopback http (network security config allows only 127.0.0.1)
LOGCAT=$(adb logcat -d || true)
absent -e 'ERR_CLEARTEXT_NOT_PERMITTED' <<<"$LOGCAT"

# tunnel mode: listens on loopback only, and the watchdog moves a failing tunnel to http2
# a syntactically token-shaped value that Cloudflare rejects (built here so no token-like literal is committed)
FAKE=$(printf '{"a":"ci-%s"}' not-a-real-tunnel | base64 | tr -d '=\n')
curl -sf -X POST -H "x-admin-key: $KEY" -H 'content-type: application/json' http://127.0.0.1:18791/api/settings \
  -d "{\"net\":\"tunnel\",\"tunnel_token\":\"$FAKE\"}"; echo
curl -sf -X POST -H "x-admin-key: $KEY" http://127.0.0.1:18791/api/restart; echo
sleep 6
curl -sf http://127.0.0.1:18790/health; echo
# apps cannot read /proc/net/tcp on Android 10+, so test it functionally:
# loopback answers, the emulator's own Wi-Fi address does not
LANIP=$(curl -sf -H "x-admin-key: $KEY" http://127.0.0.1:18791/api/status | grep -o '"lan_ip":"[0-9.]*"' | cut -d'"' -f4)
echo "lan_ip=$LANIP"
test -n "$LANIP"
mcp tcp_probe '{"host":"127.0.0.1","port":8790,"count":2,"interval_ms":0}' | grep -q '"ok\\*":2'
LANP=$(mcp tcp_probe "{\"host\":\"$LANIP\",\"port\":8790,\"count\":2,\"interval_ms\":0,\"timeout_ms\":1000}" || true)
echo "$LANP" | head -c 300; echo
grep -q '"ok\\*":0' <<<"$LANP"
echo "tunnel mode listens on loopback only"
ok=
for i in $(seq 1 60); do
  adb shell run-as $P cat files/shellgate.env | tr -d '\r' | grep -q '^tunnel_protocol=http2' && { ok=1; break; }; sleep 3
done
adb shell run-as $P cat files/logs/shellgate.log | grep -i 'tunnel mode' | tail -8
test -n "$ok"; echo "watchdog switched the tunnel to http2"
curl -sf -H "x-admin-key: $KEY" http://127.0.0.1:18791/api/status | grep -o '"protocol":"[a-z0-9]*"'

# lan+tunnel: same fake tunnel token, but the Wi-Fi address answers too (token still required),
# and /admin on the main port still 404s anything carrying Cloudflare tunnel headers
curl -sf -X POST -H "x-admin-key: $KEY" -H 'content-type: application/json' http://127.0.0.1:18791/api/settings \
  -d "{\"net\":\"lan+tunnel\",\"tunnel_token\":\"$FAKE\"}"; echo
curl -sf -X POST -H "x-admin-key: $KEY" http://127.0.0.1:18791/api/restart; echo
sleep 6
ST=$(curl -sf -H "x-admin-key: $KEY" http://127.0.0.1:18791/api/status)
echo "$ST" | grep -o '"net":"[^"]*"\|"lan_url":"[^"]*"'
echo "$ST" | grep -q '"net":"lan+tunnel"'
echo "$ST" | grep -q '"lan_url":"http://'"$LANIP"':8790/mcp"'
adb shell run-as $P cat files/logs/shellgate.log | grep -E 'lan mode|tunnel' | tail -6
mcp tcp_probe "{\"host\":\"$LANIP\",\"port\":8790,\"count\":2,\"interval_ms\":0,\"timeout_ms\":1000}" | grep -q '"ok\\*":2'
echo "lan+tunnel answers on $LANIP:8790"
http_lan() {  # $1 = request head; prints the status line seen from the Wi-Fi address
  mcp run_command "{\"command\":\"printf '$1\\\\r\\\\nHost: x\\\\r\\\\n\\\\r\\\\n' | toybox nc -w 3 $LANIP 8790 | head -1\"}"
}
if adb shell 'toybox nc --help' >/dev/null 2>&1; then
  R=$(http_lan 'POST /mcp HTTP/1.0'); echo "$R" | head -c 300; echo
  grep -q ' 401' <<<"$R"
  R=$(http_lan 'GET /admin/ HTTP/1.0\\r\\ncf-ray: 1-SJC'); echo "$R" | head -c 300; echo
  grep -q ' 404' <<<"$R"
  R=$(http_lan 'GET /admin/ HTTP/1.0'); echo "$R" | head -c 300; echo
  grep -q ' 200\| 30[1278]' <<<"$R"
  echo "lan+tunnel: /mcp needs the token, /admin 404s tunneled requests"
else
  echo "::warning::toybox nc missing; skipped the HTTP checks over the Wi-Fi address"
fi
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
