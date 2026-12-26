# 4G E2E Test Report

**Commit:** 52befcc (step 1.2 fix 8)
**Branch:** phase-1-4g-attach-data
**Date:** 2026-12-26
**Environment:** VM `root@onboarding:/opt/net/5gcore`, Docker Compose + srsRAN 26.10
**IMSI:** 001010000000192

## Test 1: Attach and ping

**Purpose:** Verify end-to-end 4G attach completes and user-plane data flows through `tun_srsue`.

**Exact VM commands:**
```
cd /opt/net/5gcore
docker compose build s3c-mme s3c-sgw s3c-pgw
docker compose up -d --force-recreate s3c-sgw s3c-pgw s3c-mme
sleep 10
nohup srsenb config/srsenb.conf > /tmp/srsenb.log 2>&1 &
sleep 6
rm -f .ctxt
nohup srsue config/srsue.conf > /tmp/srsue.log 2>&1 &
sleep 20
ping -I tun_srsue -c 4 8.8.8.8
```

**Expected log lines:**
- MME: `attach flow: attach complete for IMSI 001010000000192`
- UE: `UE has IP 10.60.0.2`
- ping: `4 packets transmitted, 4 received, 0% packet loss`

**Pass/fail criteria:**
- Pass: UE gets an IP on `tun_srsue` and ping to 8.8.8.8 returns 0% loss.
- Fail: No IP after `UE_CONFIRM_TIMEOUT` seconds, or ping loss > 0%.

**Result:** Pass (4/4 replies, 0% loss, UE IP `10.60.0.2`)

---

## Test 2: Paging by S-TMSI

**Purpose:** Verify the MME pages an idle UE by S-TMSI (not IMSI) with UE Identity Index = IMSI mod 1024 (TS 36.304 7.1), and that the UE responds with a Service Request.

**Exact VM commands:**
```
UEIP=$(ip -4 -o addr show tun_srsue | awk '{print $4}' | cut -d/ -f1)
sleep 45
docker exec s3c-pgw python3 -c "import socket,sys; socket.socket(2,2).sendto(b'wake',(sys.argv[1],9999))" $UEIP
sleep 5
docker logs s3c-mme --since 60s 2>&1 | grep -iE "downlink data|paging|page failed|service request"
grep -i paging /tmp/srsue.log | tail -5
```

**Expected log lines:**
- MME: `S11: Downlink Data Notification seq=0 for IMSI 001010000000192`
- MME: `Paging sent for IMSI 001010000000192, identity=s-tmsi, ue_index=192`
- MME: `Service Request: IMSI 001010000000192 from eNB UE-ID 2, KSI=0 SN=2 short_mac=0300 verified`

**Pass/fail criteria:**
- Pass: MME logs paging with `identity=s-tmsi`, `ue_index=192` (IMSI mod 1024), followed by a verified Service Request.
- Fail: Paging uses `identity=imsi`, wrong index, or no Service Request follows.

**Result:** Pass (paged by S-TMSI, index 192; Service Request followed 0.23s later)

---

## Test 3: Detach (PGW bearer cleanup)

**Purpose:** Verify the SGW forwards Delete Session Request to PGW-C on S5/S8, PGW terminates Gx/Gy sessions, and frees the IP/bearer.

**Exact VM commands:**
```
ping -I tun_srsue -c 3 8.8.8.8
pkill -x srsue; sleep 8
docker logs s3c-sgw --since 30s 2>&1 | grep -E "Delete Session|failed to forward"
docker logs s3c-pgw --since 30s 2>&1 | grep -iE "delete|CCR-T"
docker exec s3c-pgw python3 -c "import urllib.request;print(urllib.request.urlopen('http://127.0.0.1:8077/bearers').read().decode())"
```

**Expected log lines:**
- SGW: `SGW: Delete Session Request for IMSI 001010000000192`
- SGW: `SGW: forwarded Delete Session Request to PGW-C for IMSI 001010000000192`
- PGW: `PGW: Delete Session Response for IMSI 001010000000192`
- PGW: `{"bearers": [], "count": 0}`

**Pass/fail criteria:**
- Pass: SGW forwards Delete Session to PGW-C (no "failed to forward" error), PGW responds, bearer count = 0.
- Fail: SGW logs "failed to forward", PGW doesn't respond, or bearer count > 0.

**Result:** Pass (SGW forwarded, PGW answered, count = 0)

---

## Test 4: Gx CCR-T on detach

**Purpose:** Verify PGW sends Gx CCR-T to PCRF on bearer removal and logs the result.

**Status:** Not yet verified on VM. Gx CCR-T send/result logging was added to `pgw/src/pgw_server.py` (`send_ccr_terminate`) but the VM test did not capture a CCR-T line in the log filter.

**Expected log lines (when verified):**
- PGW: `Gx CCR-T sending session_id=<sid> imsi=001010000000192`
- PGW: `Gx CCR-T CCA session_id=<sid> result_code=2001`

**Pass/fail criteria:**
- Pass: PGW logs Gx CCR-T send and CCA result code.
- Fail: No Gx CCR-T log lines, or CCA result code >= 3000.

---

## Test 5: Gy CCR-T on detach

**Purpose:** Verify PGW sends Gy CCR-T to OCS on bearer removal.

**Status:** Not yet verified on VM. Gy CCR-T is called in `remove_bearer()` but no VM log evidence was captured.

**Pass/fail criteria:**
- Pass: OCS/PGW logs Gy CCR-T for the detached IMSI.
- Fail: No Gy CCR-T log lines.

---

## Unit tests

**Command:** `py -m pytest tests/test_pgw.py tests/test_s1ap_codec.py tests/test_s1_link.py tests/test_ip_pool.py tests/test_sgw.py`

**Result:** 92 passed.

## Open items

- Second paging after Service Request: S-TMSI is now set on the recreated S1Ue in `_begin_service_request`, but this path has not been VM-tested.
- e2e script: `check_no_leaks` uses `/bearers` count and fails if unreachable; DNS is sent via `dig -b $(ue_ip) @$DNS_HOST` through tun_srsue.
