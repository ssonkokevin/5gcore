# 4G E2E Test Report

**Commit:** 5dd018d (step 1.2 close)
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

## Test 3b: 3 consecutive idle/paging/Service Request cycles

**Purpose:** Verify the MME handles 3 back-to-back idle → paging → Service Request cycles without state corruption.

**VM commit:** a3846f3

**Exact VM commands:**
```
# After a successful attach (Test 1), repeat 3 times:
for i in 1 2 3; do
  UEIP=$(ip -4 -o addr show tun_srsue | awk '{print $4}' | cut -d/ -f1)
  sleep 45
  docker exec s3c-pgw python3 -c "import socket,sys; socket.socket(2,2).sendto(b'wake',(sys.argv[1],9999))" $UEIP
  sleep 5
  docker logs s3c-mme --since 30s 2>&1 | grep -iE "paging|service request" | tail -3
done
```

**Expected log lines (each cycle):**
- MME: `Paging sent for IMSI 001010000000192, identity=s-tmsi, ue_index=192`
- MME: `Service Request: IMSI 001010000000192 from eNB UE-ID <n>, KSI=0 SN=<n+1> short_mac=0300 verified`

**Pass/fail criteria:**
- Pass: 3 cycles all show `identity=s-tmsi`, `ue_index=192`, verified Service Request with SN 2, 3, 4.
- Fail: Any cycle shows `identity=imsi`, wrong index, or no verified Service Request.

**Result:** Pass (3 cycles: SN 2, 3, 4; identity=s-tmsi; ue_index=192)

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

**Status:** FAIL (VM at a3846f3). PCF logged CCR-T as `type=4 number=0 imsi=None` instead of `type=3 number=1 imsi=001010000000192`. Root cause: PGW sent CC-Request-Type 4 (EVENT) instead of 3 (TERMINATION), CC-Request-Number 0 instead of incrementing, and did not pass the IMSI on CCR-T. Fix committed in fd164e4 (type=3, incrementing CC-Request-Number, base AVPs no V bit, IMSI passed).

**PCF log line (FAIL):**
```
2026-12-26 18:09:56,196707 EAT / 2026-12-26 15:09:56,196707 UTC INFO pcf-gx Gx CCR type=4 number=0 session=gx-001010000000192-3001 imsi=None
```

**Expected log lines (after fix):**
- PGW: `Gx CCR-T sending session_id=<sid> imsi=001010000000192`
- PGW: `Gx CCR-T CCA session_id=<sid> result_code=2001`
- PCF: `Gx CCR type=3 number=1 session=<sid> imsi=001010000000192`

**Pass/fail criteria:**
- Pass: PGW logs Gx CCR-T send and CCA result code; PCF logs type=3 with IMSI.
- Fail: No Gx CCR-T log lines, or PCF logs type=4, or CCA result code >= 3000.

---

## Test 5: Gy CCR-T on detach

**Purpose:** Verify PGW sends Gy CCR-T to OCS on bearer removal.

**Status:** Not yet verified on VM. Gy CCR-T is called in `remove_bearer()` but no VM log evidence was captured.

**Pass/fail criteria:**
- Pass: OCS/PGW logs Gy CCR-T for the detached IMSI.
- Fail: No Gy CCR-T log lines.

---

## Test 6: GUTI re-attach

**Purpose:** Verify the MME handles a GUTI-based attach (UE sends GUTI instead of IMSI in Attach Request, MME requests identity via Identity Request/Response).

**Important:** Deleting `.ctxt` prevents GUTI re-attach — the UE's context file stores the GUTI assigned during the previous attach. Keep `.ctxt` to preserve the GUTI.

**Exact VM commands:**
```
# Step 1: Attach normally (creates .ctxt with GUTI)
cd /opt/net/5gcore
rm -f .ctxt
nohup srsue config/srsue.conf > /tmp/srsue.log 2>&1 &
sleep 20
# Verify attach succeeded and IP assigned
ip -4 -o addr show tun_srsue

# Step 2: Detach UE (preserves .ctxt for GUTI re-attach)
pkill -x srsue; sleep 8

# Step 3: Re-attach with GUTI (do NOT delete .ctxt)
nohup srsue config/srsue.conf > /tmp/srsue.log 2>&1 &
sleep 20
ip -4 -o addr show tun_srsue

# Step 4: Verify GUTI attach in MME logs
docker logs s3c-mme --since 30s 2>&1 | grep -iE "guti|identity request|identity response"
```

**Expected log lines:**
- MME: `GUTI attach: IMSI unknown, requesting identity`
- MME: `Identity Response: IMSI 001010000000192`
- MME: `attach flow: attach complete for IMSI 001010000000192`
- UE: `UE has IP 10.60.0.2` (or next available IP)

**Pass/fail criteria:**
- Pass: MME logs GUTI attach, Identity Request/Response, then attach complete with correct IMSI.
- Fail: MME crashes (NameError on `imsi`), no Identity Request, or attach fails.

**Note:** If `.ctxt` is deleted before re-attach, the UE sends IMSI attach instead of GUTI attach. The MME's `_handle_guti_attach` fix (a3846f3) sets `imsi="unknown"` and `s_tmsi=None` at attach start to prevent NameError.

**Command:** `py -m pytest tests/test_pgw.py tests/test_s1ap_codec.py tests/test_s1_link.py tests/test_ip_pool.py tests/test_sgw.py`

**Result:** 92 passed.

## Open items

### Verified on VM
- Gx CCR-T on detach: VERIFIED at 071553d (type=3, number=1, result_code=2001, IMSI passed). PCF log confirms `Gx CCR type=3 number=1`.
- Gx CCR-I: VERIFIED at 071553d (result=2001, pcc_rules=10, qos_rules=0).
- Gx client reconnect after PCF restart: VERIFIED at 071553d (reconnected at 00:07:36, next session result=2001).
- Session setup without Gx policy: VERIFIED at 071553d (warning logged when PCF stopped).
- e2e script check_dns: VERIFIED at 071553d (source-based routing, 3/3 cycles STRICT_DATA=1, no leaked rules).
- GUTI re-attach: VERIFIED at 3b8215d (GUTI → Identity Request → IMSI → Attach Accept → IP).
- MME restart → re-attach: VERIFIED at e59bb25 (IMSI attach after .ctxt removal, not GUTI → Identity Request).
- Paging + Service Request: VERIFIED at 3b8215d (2 cycles, identity=s-tmsi, ue_index=192).
- Detach (connected): VERIFIED at 3b8215d (Delete Session cause=16, count=0).
- 50-cycle soak: VERIFIED at 071553d (50/50, no leaked rules).
- Session-Id uniqueness: VERIFIED at 071553d (RFC 6733 8.8 format with random component).
- Step 1.3: VERIFIED at 9d79cb1 (dynamic allocation; static in range 10.60.100.5; static out of range 10.60.0.99 cause 84 + Attach Reject; pool size 0 cause 84 + Attach Reject; normal attach after restore; e2e 3/3). PTI extraction NOT verified by this run (still unverified on VM).

### Unverified on VM (step 1.3)
- Point 2 (Attach Reject on non-16 Create Session cause): coded, unit-tested; PTI extraction fixed (position-based parse) but unverified on VM. Not VM-ready until PTI fix verified.
- PCF CCR-T change (9a4fed6): coded; VM verification pending.

### Deferred to IMS
- Per-APN IP pools (deferred to IMS).

### Open items
- Gy CCR-T on detach: not yet verified on VM (same detach path).
- Gy client does not detect a server drop (OCSClient has no read loop).
- Gy CCA returns 2001 with no granted units.
- Second paging after Service Request: S-TMSI is now set on the recreated S1Ue in `_begin_service_request`, but this path has not been VM-tested.
- MME GUTI attach + S-TMSI preservation tests: no unit tests added yet (a3846f3 changes).
- First uplink packet from an idle UE is lost (cause unknown — srsUE or core). Open item.

### Known limitation
- Point 5: PGW restart loses bearers, no GTP Recovery handling; addresses of attached UEs can be reassigned.

## VM Soak Results (phase-1-4g-standards @ d639448)

- 50/50 attach/detach soak: PASS (0 failures)
- 3/3 idle/paging/Service Request cycles: PASS
- DL flush on Modify Bearer: verified

## VM results at fa75bef (phase-1-4g-attach-data), 2026-12-27

- 50-cycle attach/detach soak (`CYCLES=50 STRICT_DATA=1`): PASS, 50/50, no SGW errors.
- Attach, then detach: PASS (PGW bearer count 0).
- UE-initiated Service Request from idle: PASS, but only 3 of 4 pings were answered.
- Paging on downlink data: PASS. DDN 23:47:12.473, Paging .477, Service Request .627, eNB TEID .932, 1 buffered packet delivered.
- S1 Setup: one soak failed at cycle 15 when the eNB's S1 Setup was lost. docker-proxy on the SCTP port is the likely cause (not proven). fa75bef gives s3c-mme a static IP and points srsenb at it; the soak then passed with that path.

## Known gaps, accepted for Phase 1

- The MME paged a UE that was already reconnecting.
- One ping of four was lost in the wake-up test. Cause unknown.
- The MME loses its sessions when it restarts.

## phase-1-4g-followup: tested at 772f716

- SGW-PGW user plane: at fa75bef, uplink packets went from SGW to PGW without a GTP-U header. This branch adds GTP-U in both directions, with TEIDs allocated by the receiver.
- At 877189b the SGW raised NameError (`eps_bearer_id`) on every Create Session Response, so no UE could attach. Fixed in the commit that adds this section.
- The SGW GTP-U listeners now stop cleanly and release their ports.


## VM results at 772f716, 2026-12-28

- 50-cycle attach/detach soak (CYCLES=50 STRICT_DATA=1): PASS, 50/50, SGW errors 0.
- Ping after fresh attach: 4/4.
- Paging on downlink data: PASS. DDN 14:07:17.338, Paging .341, Service Request .709, eNB TEID 14:07:18.013, 1 packet delivered.
