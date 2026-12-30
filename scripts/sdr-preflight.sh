#!/usr/bin/env bash
# Pre-flight checks for an external gNB/eNB using a bladeRF SDR.
# This script does not transmit or configure RF. It only verifies that the
# Linux host can run the reference core and expose N2/N3 to the RAN host.

set -euo pipefail

fail=0
need() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "[sdr-preflight] missing: $1" >&2
    fail=1
  else
    echo "[sdr-preflight] ok: $1"
  fi
}

need docker
need ip
need ss

if command -v lsmod >/dev/null 2>&1; then
  if lsmod | grep -q '^sctp'; then
    echo "[sdr-preflight] ok: SCTP kernel module loaded"
  else
    echo "[sdr-preflight] missing: SCTP kernel module (try: sudo modprobe sctp)" >&2
    fail=1
  fi
fi

if command -v bladeRF-cli >/dev/null 2>&1; then
  bladeRF-cli --probe || {
    echo "[sdr-preflight] bladeRF-cli found but no bladeRF device was detected" >&2
    fail=1
  }
else
  echo "[sdr-preflight] warning: bladeRF-cli not installed; use a separate SDR host if intentional"
fi

if command -v docker >/dev/null 2>&1; then
  docker compose version >/dev/null 2>&1 || {
    echo "[sdr-preflight] Docker Compose v2 is required" >&2
    fail=1
  }
fi

echo "[sdr-preflight] required RAN endpoints:"
echo "  N2/NGAP  SCTP ${F5G_AMF_N2_HOST_PORT:-38413}"
echo "  N3/GTP-U UDP  ${F5G_UPF_GTPU_HOST_PORT:-18152}"
echo "[sdr-preflight] configure the RAN to use this host's reachable IP, not the Docker service names amf/upf"

if [ "$fail" -ne 0 ]; then
  exit 1
fi
echo "[sdr-preflight] PASS"
