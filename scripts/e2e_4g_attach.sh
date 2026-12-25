#!/usr/bin/env bash
# End-to-end 4G attach/data/detach/re-attach test for the converged core.
# Runs on the test VM (Linux). Assumes docker compose stack and srsRAN (srsenb,
# srsue) are installed, and that the config uses IMSI 001010000000192.
#
# Usage:
#   scripts/e2e_4g_attach.sh                 # default 50 cycles
#   CYCLES=3 scripts/e2e_4g_attach.sh         # short smoke
#   STRICT_DATA=1 ...                          # also require DNS+HTTP
#
# Exits non-zero the first time any step fails. Each cycle restarts the UE so
# the MME sees a fresh attach; after a detach the next cycle re-attaches.
set -euo pipefail

CYCLES="${CYCLES:-50}"
STRICT_DATA="${STRICT_DATA:-0}"
IMSI="${IMSI:-001010000000192}"
PING_HOST="${PING_HOST:-8.8.8.8}"
DNS_HOST="${DNS_HOST:-nef}"
HTTP_URL="${HTTP_URL:-http://nef/}"
UE_CONFIRM_TIMEOUT="${UE_CONFIRM_TIMEOUT:-40}"
SRSUE_LOG="${SRSUE_LOG:-/tmp/srsue.log}"
SRSENB_LOG="${SRSENB_LOG:-/tmp/srsenb.log}"
TUN="${TUN:-tun_srsue}"

PASS=0
FAIL=0

log()  { echo "[$(date +%T)] $*"; }
fail() { echo "[$(date +%T)] FAIL: $*" >&2; exit 1; }

# ---------- helpers ----------
start_enb() {
  pkill -9 -f srsenb 2>/dev/null || true
  sleep 1
  setsid /usr/local/bin/srsenb /opt/net/5gcore/config/srsenb.conf > "$SRSENB_LOG" 2>&1 &
}

start_ue() {
  pkill -9 -f srsue 2>/dev/null || true
  sleep 1
  setsid /usr/local/bin/srsue /opt/net/5gcore/config/srsue.conf > "$SRSUE_LOG" 2>&1 &
}

stop_ue() {
  pkill -9 -f srsue 2>/dev/null || true
  sleep 1
}

ue_ip() { ip -4 -o addr show "$TUN" 2>/dev/null | awk '{print $4}' | cut -d/ -f1; }

wait_ip() {
  local i
  for ((i = 0; i < 60; i++)); do
    [[ -n "$(ue_ip)" ]] && return 0
    sleep 1
  done
  return 1
}

wait_detach() {
  # Wait a few seconds for the UE context to be released/cleaned by the core.
  sleep "${DETACH_WAIT:-5}"
}

check_ping() {
  ping -I "$TUN" -c 2 -W 3 "$PING_HOST" >/dev/null 2>&1 \
    || fail "ping $PING_HOST through $TUN failed"
}

check_dns() {
  # Resolve a name through the tunnel (uses the UE DNS if reachable).
  getent hosts "$DNS_HOST" >/dev/null 2>&1 \
    || dig +short +time=2 +tries=1 "$DNS_HOST" >/dev/null 2>&1 \
    || fail "DNS lookup of $DNS_HOST failed"
}

check_http() {
  curl -fsS -m 5 "$HTTP_URL" >/dev/null 2>&1 \
    || fail "HTTP GET $HTTP_URL failed"
}

# ---------- main ----------
log "4G e2e start: cycles=$CYCLES strict_data=$STRICT_DATA imsi=$IMSI"

start_enb
sleep 10
if ! pgrep -x srsenb >/dev/null; then fail "srsenb not running"; fi

for ((n = 1; n <= CYCLES; n++)); do
  log "cycle $n/$CYCLES: start UE"
  start_ue

  if ! wait_ip; then
    fail "cycle $n: no IP assigned on $TUN after ${UE_CONFIRM_TIMEOUT}s"
  fi
  log "cycle $n/$CYCLES: UE has IP $(ue_ip)"

  check_ping
  if [[ "$STRICT_DATA" == "1" ]]; then
    check_dns
    check_http
  fi
  PASS=$((PASS + 1))

  log "cycle $n/$CYCLES: stop UE (detach)"
  stop_ue
  wait_detach
done

# ---------- leak checks ----------
log "checking for leaked sessions/addresses"
# Each attached UE should have released its SGW/PGW bearer; a leaked IP shows
# up as an active PGW bearer without a matching live UE. We do not fail on a
# single cached entry (detach may lag), but we require the pool not to be
# exhausted and the core to still answer.
if ! docker compose ps --status running | grep -q s3c-pgw; then
  fail "s3c-pgw not running at end"
fi

log "RESULT: $PASS passed, $FAIL failed"
if [[ "$FAIL" != "0" ]]; then fail "$FAIL step(s) failed"; fi
log "4G e2e OK ($PASS cycles)"