#!/usr/bin/env bash
# End-to-end 4G attach/data/detach/re-attach test for the converged core.
# Runs on the test VM (Linux). Assumes docker compose stack and srsRAN (srsenb,
# srsue) are installed, and that the config uses IMSI 001010000000192.
#
# Usage:
#   scripts/e2e_4g_attach.sh                 # default 50 cycles
#   CYCLES=3 scripts/e2e_4g_attach.sh         # short smoke
#   STRICT_DATA=1 ...                          # also require DNS+HTTP through tun_srsue
#
# Exits non-zero the first time any step fails. Each cycle restarts the UE so
# the MME sees a fresh attach; after a detach the next cycle re-attaches.
set -euo pipefail

CYCLES="${CYCLES:-50}"
STRICT_DATA="${STRICT_DATA:-0}"
IMSI="${IMSI:-001010000000192}"
PING_HOST="${PING_HOST:-8.8.8.8}"
DNS_HOST="${DNS_HOST:-8.8.8.8}"
HTTP_URL="${HTTP_URL:-http://example.com/}"
UE_CONFIRM_TIMEOUT="${UE_CONFIRM_TIMEOUT:-40}"
SRSUE_LOG="${SRSUE_LOG:-/tmp/srsue.log}"
SRSENB_LOG="${SRSENB_LOG:-/tmp/srsenb.log}"
TUN="${TUN:-tun_srsue}"

PASS=0
FAIL=0
ENB_PID=""
UE_PID=""

log()  { echo "[$(date +%T)] $*"; }
fail() { echo "[$(date +%T)] FAIL: $*" >&2; cleanup; exit 1; }

cleanup() {
  # Stop UE and eNB on any exit, waiting for them to end first.
  if [[ -n "${UE_PID:-}" ]] && kill -0 "$UE_PID" 2>/dev/null; then
    kill -TERM "$UE_PID" 2>/dev/null || true
    for i in $(seq 1 10); do
      kill -0 "$UE_PID" 2>/dev/null || break
      sleep 1
    done
    kill -9 "$UE_PID" 2>/dev/null || true
  fi
  if [[ -n "${ENB_PID:-}" ]] && kill -0 "$ENB_PID" 2>/dev/null; then
    kill -TERM "$ENB_PID" 2>/dev/null || true
    for i in $(seq 1 10); do
      kill -0 "$ENB_PID" 2>/dev/null || break
      sleep 1
    done
    kill -9 "$ENB_PID" 2>/dev/null || true
  fi
  pkill -TERM -f srsue 2>/dev/null || true
  pkill -TERM -f srsenb 2>/dev/null || true
  sleep 2
  pkill -9 -f srsue 2>/dev/null || true
  pkill -9 -f srsenb 2>/dev/null || true
  # Clean up policy routing rules (source-based DNS routing)
  local ueip
  ueip=$(ip -4 -o addr show "${TUN:-tun_srsue}" 2>/dev/null | awk '{print $4}' | cut -d/ -f1) || true
  if [[ -n "$ueip" ]]; then
    ip rule del from "$ueip" table 100 2>/dev/null || true
    ip route flush table 100 2>/dev/null || true
  fi
}
trap cleanup EXIT

# ---------- helpers ----------
start_enb() {
  pkill -9 -f srsenb 2>/dev/null || true
  sleep 1
  setsid /usr/local/bin/srsenb /opt/net/5gcore/config/srsenb.conf > "$SRSENB_LOG" 2>&1 &
  ENB_PID=$!
}

start_ue() {
  pkill -9 -f srsue 2>/dev/null || true
  sleep 1
  setsid /usr/local/bin/srsue /opt/net/5gcore/config/srsue.conf > "$SRSUE_LOG" 2>&1 &
  UE_PID=$!
}

stop_ue() {
  # Detach cleanly: TERM first, wait, then KILL if needed.
  if [[ -n "${UE_PID:-}" ]] && kill -0 "$UE_PID" 2>/dev/null; then
    kill -TERM "$UE_PID" 2>/dev/null || true
    for i in $(seq 1 10); do
      kill -0 "$UE_PID" 2>/dev/null || break
      sleep 1
    done
    kill -9 "$UE_PID" 2>/dev/null || true
  fi
  pkill -TERM -f srsue 2>/dev/null || true
  sleep 2
  pkill -9 -f srsue 2>/dev/null || true
  UE_PID=""
}

ue_ip() { ip -4 -o addr show "$TUN" 2>/dev/null | awk '{print $4}' | cut -d/ -f1; }

wait_ip() {
  local i
  for ((i = 0; i < UE_CONFIRM_TIMEOUT; i++)); do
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
  # Force DNS traffic through tun_srsue by adding a policy rule so only
  # packets sourced from the UE IP use tun_srsue. Binding with -b alone
  # does not override the routing table, and a host route to 8.8.8.8 would
  # loop the core's own traffic.
  local ueip
  ueip=$(ue_ip)
  ip rule add from "$ueip" table 100 2>/dev/null || true
  ip route add default dev "$TUN" table 100 2>/dev/null || true
  dig +short +time=2 +tries=3 -b "$ueip" @"$DNS_HOST" example.com >/dev/null 2>&1 \
    || { ip rule del from "$ueip" table 100 2>/dev/null || true; ip route flush table 100 2>/dev/null || true; fail "DNS lookup via tun_srsue to $DNS_HOST failed"; }
  ip rule del from "$ueip" table 100 2>/dev/null || true
  ip route flush table 100 2>/dev/null || true
}

check_http() {
  curl -fsS -m 5 --interface "$TUN" "$HTTP_URL" >/dev/null 2>&1 \
    || fail "HTTP GET $HTTP_URL through $TUN failed"
}

check_no_leaks() {
  # Query PGW /bearers from inside the container (port 8077 is not published
  # to the host). Fail hard if unreachable or if "count"/"allocated" missing.
  local output
  output=$(docker exec s3c-pgw python3 -c "
import urllib.request, json, sys
try:
    with urllib.request.urlopen('http://127.0.0.1:8077/bearers', timeout=5) as r:
        d = json.load(r)
        print(str(d.get('count', 'MISSING')) + ' ' + str(d.get('allocated', 'MISSING')))
except Exception as e:
    print('ERROR:' + str(e))
" 2>/dev/null) || output="ERROR"
  if [[ "$output" == ERROR* || "$output" == *MISSING* || -z "$output" ]]; then
    fail "PGW /bearers unreachable or missing count/allocated ('$output'): cannot verify no leaked sessions"
  fi
  local count allocated
  count=$(echo "$output" | awk '{print $1}')
  allocated=$(echo "$output" | awk '{print $2}')
  if [[ "$count" != "0" ]]; then
    fail "PGW reports $count active bearer(s) after detach: possible IP/session leak"
  fi
  if [[ "$allocated" != "0" ]]; then
    fail "PGW reports $allocated allocated IP(s) after detach: possible IP leak"
  fi
}

# ---------- main ----------
log "4G e2e start: cycles=$CYCLES strict_data=$STRICT_DATA imsi=$IMSI"

start_enb
sleep 10
if ! pgrep -x srsenb >/dev/null; then fail "srsenb not running"; fi

for ((n = 1; n <= CYCLES; n++)); do
  log "cycle $n/$CYCLES: restart eNB"
  start_enb
  sleep 6
  if ! pgrep -x srsenb >/dev/null; then fail "cycle $n: srsenb not running"; fi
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
  check_no_leaks
done

# ---------- leak checks ----------
log "checking for leaked sessions/addresses"
if ! docker compose ps --status running | grep -q s3c-pgw; then
  fail "s3c-pgw not running at end"
fi
check_no_leaks

log "RESULT: $PASS passed, $FAIL failed"
if [[ "$FAIL" != "0" ]]; then fail "$FAIL step(s) failed"; fi
log "4G e2e OK ($PASS cycles)"
