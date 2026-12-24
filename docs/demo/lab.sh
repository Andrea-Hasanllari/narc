#!/usr/bin/env bash
# narc lab — stage the failures narc diagnoses, so you can watch it work.
#
# Everything here is a *real* failure against real software: a real Postgres with
# a real lock queue, real expired certificates, real sockets stuck in CLOSE_WAIT.
# Nothing is mocked, because a diagnostic tool demoed against mocks tells you
# nothing about whether it works.
#
#   docs/demo/lab.sh up          start the lab (builds narc if needed)
#   docs/demo/lab.sh scenarios   the commands to run, and what each should show
#   docs/demo/lab.sh block       put the database into a real blocking chain
#   docs/demo/lab.sh avblock     block behind an autovacuum worker (⑱: the
#                                holder is not a client backend)
#   docs/demo/lab.sh leak        leak sockets *to* a peer (narc why → SELF)
#   docs/demo/lab.sh hostleak    leak sockets on this host (narc doctor/conns)
#   docs/demo/lab.sh status      what's running
#   docs/demo/lab.sh down        stop everything
#
# Rootless: containers via podman, everything else as your own user.
set -euo pipefail

STATE="${TMPDIR:-/tmp}/narc-lab"
PG_PORT=55432
MY_PORT=55306
TLS_EXPIRED=9443
TLS_SOON=9444
TLS_OK=9445
REFUSED=9
export NARC_LAB_PG_DSN="postgres://narc:s3cr3t!@127.0.0.1:${PG_PORT}/narc?sslmode=disable"

here() { cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd; }
ROOT=$(here)

c_ok()   { printf '\033[32m%s\033[0m\n' "$*"; }
c_dim()  { printf '\033[2m%s\033[0m\n' "$*"; }
c_head() { printf '\n\033[1;36m%s\033[0m\n' "$*"; }

# ensure_narc builds the binary if it isn't there. build.sh containerises itself
# when there's no local Go, so this works on a machine with no toolchain — which
# is the machine narc is developed on.
ensure_narc() {
  [ -x "$ROOT/narc" ] && return 0
  c_head "narc binary"
  ( cd "$ROOT" && ./build.sh --dev )
}

# ---- certificates -----------------------------------------------------------
# Three certs: one already expired, one expiring inside narc's warning window,
# one healthy. narc's TLS layer has to tell them apart, and "expired" is the
# case that had never been staged against it before this lab existed.
gen_certs() {
  mkdir -p "$STATE/certs"
  local now past_start past_end soon_end far_end
  now=$(date -u +%Y%m%d%H%M%SZ)
  past_start=$(date -u -d '-400 days' +%Y%m%d%H%M%SZ)
  past_end=$(date -u -d '-30 days' +%Y%m%d%H%M%SZ)
  soon_end=$(date -u -d '+10 days' +%Y%m%d%H%M%SZ)
  far_end=$(date -u -d '+400 days' +%Y%m%d%H%M%SZ)

  _gen() { # name, notBefore, notAfter, CN
    [ -f "$STATE/certs/$1.crt" ] && return 0
    openssl req -x509 -newkey rsa:2048 -nodes \
      -keyout "$STATE/certs/$1.key" -out "$STATE/certs/$1.crt" \
      -subj "/CN=$4" -addext "subjectAltName=DNS:$4,IP:127.0.0.1" \
      -not_before "$2" -not_after "$3" >/dev/null 2>&1
  }
  _gen expired "$past_start" "$past_end" expired.narc.lab
  _gen soon    "$now"        "$soon_end" expiring.narc.lab
  _gen ok      "$now"        "$far_end"  healthy.narc.lab
}

# ---- lifecycle --------------------------------------------------------------
up() {
  mkdir -p "$STATE"
  ensure_narc
  c_head "certificates"
  gen_certs
  c_ok "  expired (30 days ago), expiring (10 days), healthy (400 days)"

  c_head "TLS servers"
  start_tls expired "$TLS_EXPIRED"
  start_tls soon    "$TLS_SOON"
  start_tls ok      "$TLS_OK"

  c_head "databases"
  start_pg
  start_my

  c_head "ready"
  status
  echo
  c_dim "run 'docs/demo/lab.sh scenarios' for the tour"
}

start_tls() { # name, port
  if ss -ltn "sport = :$2" 2>/dev/null | grep -q LISTEN; then
    c_dim "  :$2 already listening — leaving it alone"
    return
  fi
  nohup python3 "$ROOT/docs/demo/tlsserve.py" "$2" \
    "$STATE/certs/$1.crt" "$STATE/certs/$1.key" >"$STATE/tls-$1.log" 2>&1 &
  echo $! > "$STATE/tls-$1.pid"
  sleep 0.3
  c_ok "  :$2  $1 certificate"
}

start_pg() {
  if podman container exists narc-lab-pg 2>/dev/null; then
    c_dim "  postgres already up on :$PG_PORT"
  else
    podman run -d --rm --name narc-lab-pg \
      -e POSTGRES_PASSWORD='s3cr3t!' -e POSTGRES_USER=narc -e POSTGRES_DB=narc \
      -p "$PG_PORT:5432" docker.io/library/postgres:16 >/dev/null
    printf '  postgres starting'
    for _ in $(seq 1 40); do
      podman exec narc-lab-pg pg_isready -U narc -q 2>/dev/null && break
      printf '.'; sleep 1
    done
    echo
    podman exec narc-lab-pg psql -U narc -d narc -q \
      -c 'CREATE TABLE IF NOT EXISTS acct(id int primary key, bal int);' \
      -c 'INSERT INTO acct VALUES (1,100) ON CONFLICT DO NOTHING;' >/dev/null
    c_ok "  :$PG_PORT  postgres 16 (healthy)"
  fi
}

start_my() {
  if podman container exists narc-lab-my 2>/dev/null; then
    c_dim "  mysql already up on :$MY_PORT"
    return
  fi
  podman run -d --rm --name narc-lab-my \
    -e MYSQL_ROOT_PASSWORD='r00t!pw' -e MYSQL_DATABASE=narc \
    -p "$MY_PORT:3306" docker.io/library/mysql:8.0 >/dev/null
  printf '  mysql starting (slower, ~15s)'
  for _ in $(seq 1 60); do
    podman exec narc-lab-my mysqladmin ping -uroot -p'r00t!pw' --silent >/dev/null 2>&1 && break
    printf '.'; sleep 1
  done
  echo
  c_ok "  :$MY_PORT  mysql 8.0"
}

down() {
  podman rm -f narc-lab-pg narc-lab-my >/dev/null 2>&1 || true
  for f in "$STATE"/*.pid; do
    [ -e "$f" ] || continue
    kill "$(cat "$f")" 2>/dev/null || true
    rm -f "$f"
  done
  pkill -f 'leakto.py' 2>/dev/null || true
  pkill -f 'demo/leak.py' 2>/dev/null || true
  c_ok "lab down (certificates kept in $STATE/certs)"
}

status() {
  printf '  %-28s %s\n' "postgres :$PG_PORT" "$(podman container exists narc-lab-pg 2>/dev/null && echo up || echo down)"
  printf '  %-28s %s\n' "mysql    :$MY_PORT" "$(podman container exists narc-lab-my 2>/dev/null && echo up || echo down)"
  for p in "$TLS_EXPIRED:expired cert" "$TLS_SOON:expiring cert" "$TLS_OK:healthy cert"; do
    port=${p%%:*}; what=${p#*:}
    printf '  %-28s %s\n' "tls      :$port ($what)" \
      "$(ss -ltn "sport = :$port" 2>/dev/null | grep -q LISTEN && echo up || echo down)"
  done
}

# ---- failure generators -----------------------------------------------------

# block builds a genuine lock queue: one session holds a row and sleeps, three
# more pile up behind it. narc has to find the *root* of that chain, which is not
# the same as the first edge it sees.
block() {
  podman container exists narc-lab-pg 2>/dev/null || { echo "postgres isn't up — run 'lab.sh up'"; exit 1; }
  local hold=${1:-120}
  podman exec -d narc-lab-pg psql -U narc -d narc -q \
    -c "BEGIN; UPDATE acct SET bal=bal-1 WHERE id=1; SELECT pg_sleep($hold);" >/dev/null
  sleep 2
  for _ in 1 2 3; do
    podman exec -d narc-lab-pg psql -U narc -d narc -q \
      -c "BEGIN; UPDATE acct SET bal=bal+1 WHERE id=1; COMMIT;" >/dev/null
  done
  sleep 3
  c_ok "blocking chain live for ~${hold}s"
  c_dim "  NARC_DSN=\"\$(docs/demo/lab.sh dsn)\" narc why 127.0.0.1:$PG_PORT"
}

# avblock stages the ⑱ case: the thing holding the lock is *not* a client
# backend, so it never appears in pg_stat_activity's client-backend list and
# narc used to name its PID with nothing to say about it.
#
# Two details make this work at all. Autovacuum normally yields the moment it
# blocks somebody — the waiter signals it to cancel once deadlock_timeout
# expires — so the waiter sets deadlock_timeout high, which holds the window
# open instead of racing it. And the vacuum has to still be running when narc
# looks, hence the deliberately crippled cost limit: it crawls rather than
# finishing in the gap between staging and measuring.
avblock() {
  podman container exists narc-lab-pg 2>/dev/null || { echo "postgres isn't up — run 'lab.sh up'"; exit 1; }
  local hold=${1:-120}
  local psql=(podman exec narc-lab-pg psql -U narc -d narc -q)

  "${psql[@]}" \
    -c "ALTER SYSTEM SET autovacuum_naptime='1s';" \
    -c "ALTER SYSTEM SET autovacuum_vacuum_threshold=1;" \
    -c "ALTER SYSTEM SET autovacuum_vacuum_scale_factor=0;" \
    -c "ALTER SYSTEM SET autovacuum_vacuum_cost_limit=1;" \
    -c "ALTER SYSTEM SET autovacuum_vacuum_cost_delay='100ms';" \
    -c "SELECT pg_reload_conf();" >/dev/null

  printf '  staging dead tuples...'
  "${psql[@]}" \
    -c "DROP TABLE IF EXISTS big;" \
    -c "CREATE TABLE big AS SELECT g AS id, repeat('x',200) AS pad FROM generate_series(1,400000) g;" \
    -c "DELETE FROM big WHERE id % 2 = 0;" >/dev/null 2>&1
  echo

  printf '  waiting for autovacuum to take the table'
  local av=""
  for _ in $(seq 1 90); do
    av=$(podman exec narc-lab-pg psql -U narc -d narc -tAc \
      "SELECT pid FROM pg_stat_activity WHERE backend_type='autovacuum worker' AND query LIKE '%public.big%';" 2>/dev/null)
    [ -n "$av" ] && break
    printf '.'; sleep 1
  done
  echo
  [ -n "$av" ] || { echo "  autovacuum never picked up public.big — try again"; exit 1; }

  podman exec -d narc-lab-pg psql -U narc -d narc -q \
    -c "SET deadlock_timeout='90s'; BEGIN; LOCK TABLE big IN ACCESS EXCLUSIVE MODE; SELECT pg_sleep($hold);" >/dev/null
  sleep 3
  c_ok "autovacuum worker (pid $av) is blocking a LOCK TABLE for ~${hold}s"
  c_dim "  narc db pg \"\$(docs/demo/lab.sh dsn)\"   → holder names the autovacuum, not just a PID"
}

leak() {     # client-side pileup toward a peer → narc why SELF
  nohup python3 "$ROOT/docs/demo/leakto.py" "${1:-30}" "${2:-120}" >"$STATE/leakto.log" 2>&1 &
  echo $! > "$STATE/leakto.pid"
  sleep 1.5
  local port
  port=$(grep -o 'toward 127.0.0.1:[0-9]*' "$STATE/leakto.log" | cut -d: -f2 | head -1)
  c_ok "30 sockets stuck in CLOSE_WAIT toward 127.0.0.1:$port"
  c_dim "  narc why 127.0.0.1:$port"
}

hostleak() { # server-side pileup on this host → narc doctor / conns
  nohup python3 "$ROOT/docs/demo/leak.py" "${1:-15}" "${2:-120}" >"$STATE/leak.log" 2>&1 &
  echo $! > "$STATE/leak.pid"
  sleep 1.5
  c_ok "$(cat "$STATE/leak.log")"
  c_dim "  narc doctor    ·    narc conns --flagged"
}

# ---- the tour ---------------------------------------------------------------
scenarios() {
  local n=narc
  [ -x "$ROOT/narc" ] && n="$ROOT/narc"
  cat <<TOUR

$(c_head "1 · triage this machine — start here")
  $n doctor
  $n doctor --json | jq '.findings[] | select(.severity=="critical")'
      exit 0 clean · 1 warnings · 2 critical

$(c_head "2 · a healthy service, end to end")
  $n why 127.0.0.1:$TLS_OK
      every layer ✓, and a verdict saying so. ruling layers *out* is the point.

$(c_head "3 · nothing is listening (refused ≠ filtered)")
  $n why 127.0.0.1:$REFUSED
      L4 ✗ "nothing is listening" — and L3 ✓, because a refusal proves the host is up.

$(c_head "4 · the port is filtered (a firewall, not the service)")
  $n why 8.8.8.8:12345
      L4 ✗ "filtered" — pings answer, the port never replies. different team.

$(c_head "5 · the host isn't there")
  $n why 192.168.1.200:443        # pick an unused address on your LAN
      L3 ✗, and narc walks the path to name the last hop that answered.

$(c_head "6 · the name doesn't resolve")
  $n why nope.invalid:443
      DNS ✗ — everything else "not reached", never a misleading ✓.

$(c_head "7 · an expired TLS certificate")
  $n why 127.0.0.1:$TLS_EXPIRED
      TLS ✗ expired 30 days ago.
  $n why 127.0.0.1:$TLS_SOON
      TLS ⚠ expires in 9 days — degraded, exit 1, not an outage yet.

$(c_head "8 · the database is blocked (the flagship)")
  docs/demo/lab.sh block
  NARC_DSN="\$(docs/demo/lab.sh dsn)" $n why 127.0.0.1:$PG_PORT
      network fine, port fine, app fine — DEP ✗ names the *root* of the lock
      queue and how many sessions it holds. verdict: "the database is blocked".
  NARC_DSN="\$(docs/demo/lab.sh dsn)" $n db pg --watch
      live panel. 'a' toggles all sessions, 'p' pauses.

$(c_head "8b · the blocker is not a session you can kill (⑱)")
  docs/demo/lab.sh avblock       # takes ~15s to stage; autovacuum has to start
  $n db pg "\$(docs/demo/lab.sh dsn)"
      holder reads "autovacuum: VACUUM ANALYZE public.big (autovacuum worker)".
      it used to read "-": pg_blocking_pids names any backend, but the session
      list is client backends only, so the holder had no row to join against.
      the distinction matters because the remedy inverts — you do not kill this
      one, you wait for it or tune autovacuum.

$(c_head "9 · this host is leaking sockets at a healthy peer")
  docs/demo/lab.sh leak
  $n why 127.0.0.1:<the port it prints>
      nothing broken at the far end, SELF ✗. the bug is on this side —
      no other single command tells you that.

$(c_head "10 · a socket leak on this machine")
  docs/demo/lab.sh hostleak
  $n doctor                     # CRITICAL, names the pid, exit 2
  $n conns --flagged            # the sockets themselves
  $n conns --watch --flagged    # live

$(c_head "11 · an MTU blackhole — the failure nothing else sees")
  docs/demo/mtuhole.sh $n path 10.99.1.2
  docs/demo/mtuhole.sh $n why  10.99.1.2:8080
      the port opens and the connection would hang. narc measures where packets
      start vanishing and gives you the MSS clamp. needs no root.

$(c_head "12 · what's between here and there")
  $n path 8.8.8.8
  $n path 8.8.8.8 --json | jq '.mtu'
      hops, real path MTU, and whether your resolvers agree.

$(c_head "13 · the network, and what changed since last time")
  sudo $n subnet 192.168.1.0/24      # live dashboard; enter = host detail, w = watch
  $n log 192.168.1.0/24              # every stored sweep, and what changed at each
  $n diff 192.168.1.0/24 24h latest  # any two points in time
  $n snapshots                       # what's on disk (hostnames + MACs)

$(c_head "14 · what narc can and can't do here")
  $n caps
      every gap, why it exists, and what it costs you. absence never reads as health.

TOUR
}

case "${1:-}" in
  up)         up ;;
  build)      ensure_narc || ( cd "$ROOT" && ./build.sh --dev ) ;;
  down)       down ;;
  status)     c_head "narc lab"; status ;;
  scenarios)  scenarios ;;
  block)      block "${2:-120}" ;;
  avblock)    avblock "${2:-120}" ;;
  leak)       leak "${2:-30}" "${3:-120}" ;;
  hostleak)   hostleak "${2:-15}" "${3:-120}" ;;
  dsn)        echo "$NARC_LAB_PG_DSN" ;;
  *)
    sed -n '2,20p' "${BASH_SOURCE[0]}" | sed 's/^# \?//'
    exit 2 ;;
esac
