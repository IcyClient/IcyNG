#!/usr/bin/env bash
# Host evidence for tools/native/icybindshim.c: builds the shim
# and the test program for the host, runs the "engine" server
# under LD_PRELOAD + ICY_UNIX_DIR, and proves:
#   1. no TCP listener on the engine port (connect refused,
#      absent from /proc/net/tcp),
#   2. the UDP relay port never answers on real loopback UDP,
#   3. the Unix socket path accepts and echoes,
#   4. a client under the same shim reaches the engine via
#      connect() interception (TCP) and via the converted
#      datagram relay (UDP bind/sendto/recvfrom).
#   5. IPv6 [::1] stream/datagram binds convert the same
#      way (no [::1] listener in /proc/net/tcp6),
#   6. bind never steals an existing socket file
#      (EADDRINUSE, live listener untouched),
#   7. without a valid ICY_UNIX_DIR, loopback/wildcard
#      binds fail closed instead of binding for real,
#   8. an explicit non-loopback stream bind fails closed,
#   9. sendto on a fresh unbound UDP socket converts (or
#      fails when no relay exists), never real loopback,
#  10. fds >= 8192 are tracked and close_range forgets
#      state and unlinks the owned socket file,
#  11. fix7 probes: close_range flag/range validation,
#      inode-verified unlink, double bind, bound-UDP
#      connect, pre-bound sendto refusal, nonzero
#      wildcard datagram bind refusal.
# Exit 0 only when every check passes. Not part of the APK.
set -u
cd "$(dirname "$0")/.."
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"; kill ${SRV:-} 2>/dev/null' EXIT
mkdir -p "$WORK/ux"
gcc -O2 -fPIC -shared -Wall -Wextra -o "$WORK/libicybindshim.so" \
  tools/native/icybindshim.c -ldl -lpthread || exit 1
gcc -O2 -Wall -Wextra -o "$WORK/bindshim-host-test" \
  tools/native/bindshim-host-test.c || exit 1
TCP_PORT=18199
ICY_UNIX_DIR="$WORK/ux" LD_PRELOAD="$WORK/libicybindshim.so" \
  "$WORK/bindshim-host-test" server "$TCP_PORT" >"$WORK/server.log" 2>&1 &
SRV=$!
for i in $(seq 1 50); do
  grep -q "^READY" "$WORK/server.log" && break
  sleep 0.1
done
cat "$WORK/server.log"
UDP_PORT="$(sed -n 's/.*udp=\([0-9]*\).*/\1/p' "$WORK/server.log")"
[ -n "$UDP_PORT" ] || { echo "FAIL: server did not become ready"; exit 1; }
ls -l "$WORK/ux"
fail=0
python3 - "$TCP_PORT" "$UDP_PORT" "$WORK/ux" <<'PYEOF' || fail=1
import socket, sys
tcp_port, udp_port, ux = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
# 1. Real TCP loopback must refuse: no listener exists.
s = socket.socket()
s.settimeout(2)
try:
    s.connect(("127.0.0.1", tcp_port))
    print("FAIL tcp-loopback: connection accepted (listener exists)")
    sys.exit(1)
except OSError as e:
    print(f"OK tcp-loopback refused: {e}")
s.close()
# 1b. Absent from /proc/net/tcp listeners.
hexport = format(tcp_port, "04X")
found = [l for l in open("/proc/net/tcp") if f":{hexport} " in l
         and l.split()[3] == "0A"]
print("OK /proc/net/tcp: no listener" if not found
      else f"FAIL /proc/net/tcp listener: {found}")
if found:
    sys.exit(1)
# 2. Real UDP loopback must never answer.
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u.settimeout(1.5)
u.sendto(b"UDP-PING", ("127.0.0.1", udp_port))
try:
    data, _ = u.recvfrom(64)
    print(f"FAIL udp-loopback answered: {data!r}")
    sys.exit(1)
except OSError as e:
    print(f"OK udp-loopback silent: {e}")
u.close()
# 3. Unix socket path works.
x = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
x.settimeout(3)
x.connect(f"{ux}/tcp-{tcp_port}.sock")
x.sendall(b"PING")
data = x.recv(64)
print(f"OK unix-stream echo: {data!r}")
x.close()
if data != b"PONG":
    sys.exit(1)
PYEOF
echo "== shim tcp-client"
ICY_UNIX_DIR="$WORK/ux" LD_PRELOAD="$WORK/libicybindshim.so" \
  "$WORK/bindshim-host-test" tcp-client "$TCP_PORT" || fail=1
echo "== shim udp-client (relay port $UDP_PORT)"
ICY_UNIX_DIR="$WORK/ux" LD_PRELOAD="$WORK/libicybindshim.so" \
  "$WORK/bindshim-host-test" udp-client "$UDP_PORT" || fail=1
echo "== shim udp-sendto-fresh (relay port $UDP_PORT)"
ICY_UNIX_DIR="$WORK/ux" LD_PRELOAD="$WORK/libicybindshim.so" \
  "$WORK/bindshim-host-test" udp-sendto-fresh "$UDP_PORT" || fail=1
echo "== shim udp-sendto-expect-fail (no relay on 19999)"
ICY_UNIX_DIR="$WORK/ux" LD_PRELOAD="$WORK/libicybindshim.so" \
  "$WORK/bindshim-host-test" udp-sendto-expect-fail 19999 || fail=1

echo "== IPv6 server under shim"
V6_PORT=18299
ICY_UNIX_DIR="$WORK/ux" LD_PRELOAD="$WORK/libicybindshim.so" \
  "$WORK/bindshim-host-test" v6-server "$V6_PORT" \
  >"$WORK/server6.log" 2>&1 &
SRV6=$!
for i in $(seq 1 50); do
  grep -q "^READY6" "$WORK/server6.log" && break
  sleep 0.1
done
cat "$WORK/server6.log"
grep -q "^READY6" "$WORK/server6.log" || fail=1
python3 - "$V6_PORT" <<'PYEOF' || fail=1
import socket, sys
port = int(sys.argv[1])
s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
s.settimeout(2)
try:
    s.connect(("::1", port))
    print("FAIL tcp6-loopback: connection accepted (listener exists)")
    sys.exit(1)
except OSError as e:
    print(f"OK tcp6-loopback refused: {e}")
s.close()
hexport = format(port, "04X")
found = [l for l in open("/proc/net/tcp6") if f":{hexport} " in l
         and l.split()[3] == "0A"]
print("OK /proc/net/tcp6: no listener" if not found
      else f"FAIL /proc/net/tcp6 listener: {found}")
if found:
    sys.exit(1)
PYEOF
echo "== shim v6-client"
ICY_UNIX_DIR="$WORK/ux" LD_PRELOAD="$WORK/libicybindshim.so" \
  "$WORK/bindshim-host-test" v6-client "$V6_PORT" || fail=1
kill "$SRV6" 2>/dev/null

echo "== no-steal: existing live socket file"
python3 - "$WORK/ux" >"$WORK/steal.log" 2>&1 <<'PYEOF' &
import socket, sys
path = f"{sys.argv[1]}/tcp-18399.sock"
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(path)
srv.listen(1)
print("STEAL-READY", flush=True)
conn, _ = srv.accept()
data = conn.recv(64)
conn.sendall(b"ORIGINAL:" + data)
conn.close()
srv.close()
PYEOF
STEAL=$!
for i in $(seq 1 50); do
  grep -q "STEAL-READY" "$WORK/steal.log" && break
  sleep 0.1
done
ICY_UNIX_DIR="$WORK/ux" LD_PRELOAD="$WORK/libicybindshim.so" \
  "$WORK/bindshim-host-test" bind-expect-fail tcp4 18399 || fail=1
python3 - "$WORK/ux" <<'PYEOF' || fail=1
import socket, sys
x = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
x.settimeout(3)
x.connect(f"{sys.argv[1]}/tcp-18399.sock")
x.sendall(b"who")
data = x.recv(64)
print(f"OK original listener intact: {data!r}")
x.close()
if data != b"ORIGINAL:who":
    sys.exit(1)
PYEOF
kill "$STEAL" 2>/dev/null

echo "== no-dir fail-closed binds"
for kind in tcp4 wild4 tcp6 wild6 udp4; do
  env -u ICY_UNIX_DIR LD_PRELOAD="$WORK/libicybindshim.so" \
    "$WORK/bindshim-host-test" bind-expect-fail "$kind" 18699 \
    || fail=1
done
echo "== invalid-dir fail-closed bind"
ICY_UNIX_DIR="$WORK/does-not-exist" \
  LD_PRELOAD="$WORK/libicybindshim.so" \
  "$WORK/bindshim-host-test" bind-expect-fail tcp4 18699 || fail=1

echo "== specific-interface stream bind fail-closed"
LOCAL_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
case "$LOCAL_IP" in
  ""|127.*)
    # No non-loopback local IP on this host: use TEST-NET-1.
    # The kernel would also refuse it, so this checks the
    # shim returns EADDRNOTAVAIL (99) on the specific-bind
    # path rather than distinguishing shim vs kernel.
    LOCAL_IP="192.0.2.1"
    echo "NOTE specific4: no local non-loopback IP, using $LOCAL_IP"
    ;;
esac
SPEC_OUT="$(ICY_UNIX_DIR="$WORK/ux" \
  LD_PRELOAD="$WORK/libicybindshim.so" \
  "$WORK/bindshim-host-test" bind-expect-fail specific4 18799 \
  "$LOCAL_IP")" || fail=1
echo "$SPEC_OUT"
case "$SPEC_OUT" in
  *"errno=99"*) echo "OK specific4 EADDRNOTAVAIL" ;;
  *) echo "FAIL specific4 errno != 99"; fail=1 ;;
esac

echo "== high-fd tracking"
ICY_UNIX_DIR="$WORK/ux" LD_PRELOAD="$WORK/libicybindshim.so" \
  "$WORK/bindshim-host-test" high-fd 18499 || fail=1
echo "== close_range forgets state"
ICY_UNIX_DIR="$WORK/ux" LD_PRELOAD="$WORK/libicybindshim.so" \
  "$WORK/bindshim-host-test" close-range 18599 || fail=1
echo "== fix7 probes"
ICY_UNIX_DIR="$WORK/ux" LD_PRELOAD="$WORK/libicybindshim.so" \
  "$WORK/bindshim-host-test" fix7-probes 18899 || fail=1

sleep 0.3
echo "== server log"
cat "$WORK/server.log"
kill "$SRV" 2>/dev/null
if [ "$fail" -eq 0 ]; then
  echo "BINDSHIM-HOST-TEST PASS"
else
  echo "BINDSHIM-HOST-TEST FAIL"
fi
exit "$fail"
