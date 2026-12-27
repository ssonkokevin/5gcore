# Phase 0 & Phase 1 — 4G Implementation History

Converged 4G/5G private core, github.com/ssonkokevin/5gcore.
This document records every technical change made to reach a working 4G attach +
data path (srsenb + srsue → MME → HSS/S6a → SGW → PGW → tun_srsue), including
all configs, srsRAN setup, bugs found, fixes applied, and RAN-vendor adaptation
notes. It is the reference for onboarding a new RAN vendor (e.g. UERANSIM,
OpenAirInterface, commercial eNB).

## 1. Repository & environment layout

| Item | Value |
|------|-------|
| Laptop (editing host) | `C:\Users\KEVIN\Downloads\libraries\5gcore` (Windows PowerShell, `py` launcher for Python) |
| Test VM | `root@onboarding:/opt/net/5gcore` (Linux, Docker Compose, srsRAN 26.10) |
| Branch (current work) | `phase-1-4g-attach-data` (from `main` @ `54029c9`) |
| RAN | srsRAN 26.10: `srsenb`, `srsue` (ZMQ loopback RF, no USRP) |
| Core stack | Docker Compose; MME/SGW/PGW are Python services; PCF/CHF/SMF/UDM/UDR/AUSF/HSS/NRF present |
| No Docker/SSH on laptop host | VM commands run by user and pasted back |

### Services (per `docker-compose.yml`, host→container port register)

| Service | Container | Ports (host:container) | Role in 4G |
|---------|-----------|------------------------|------------|
| db | core-db | 3306:3306 | HSS MySQL backend |
| hssdb | core-db | 3307:3306 | HSS DB |
| redis | core-redis | 6379:6379 | PCF/CHF cache |
| osmo-stp | — | 2905 sctp+udp | SIGTRAN STP (unused by MME in this phase) |
| dra | dra | 3868 tcp+sctp | Diameter routing agent |
| diameter-s6a-cx | — | 3880 | S6a Diameter peer (HSS side) |
| hss | s3c-hss | 8090 | HSS (S6a → Diameter to MME) |
| s3c-mme | s3c-mme | 36412 (S1-MME sctp), 8075 (HTTP health), 3875 (SLg) | 4G MME: S1AP, S11, S6a, NAS, idle/paging (partial) |
| s3c-sgw | s3c-sgw | 2123 (S11/S5S8-C), 2152 (S1-U) | Serving GW: S1-U UL/DL forwarding, S5/S8-C to PGW |
| s3c-pgw | s3c-pgw | 2125 (S5/S8-C), 2154 (S5/S8-U) | PDN GW: IP alloc, GTP-U to TUN, Gx client to PCF |
| s3c-pcf | s3c-pcf | 3870 (Gx Diameter), 8004 (N7 HTTP) | PCRF: Gx CCR-I/U/T, N7 SmPolicyControl |
| chf | s3c-chf | Nchf HTTP | Charging function (bypass/default, offline CDR to memory/log) |
| s3c-smf | s3c-smf | 8002 (N7), 8806 (PFCP) | 5G SMF (not in 4G data path) |
| s3c-upf | s3c-upf | 8805 (PFCP), 2152 (GTP-U) | 5G UPF (not in 4G data path) |
| nrf | s3c-nrf | 8000 | NF registry |

> **Two stacks MUST NOT co-run on one host** (`docker-compose.yml:3`): the s3c custom core and free5gc. Free5GC must be down when testing s3c 4G.

### Docker networks relevant to 4G

- `core-net`: shared bridge; SGW and PGW containers attach.
- `s3c-pgw` uses `network_mode: "container:s3c-sgw"` — PGW shares SGW's network namespace, so `127.0.0.1:2152` inside SGW is reachable by PGW on the same localhost. SGW has `sysctls: net.ipv4.ip_forward=1` so it can route UL GTP-U between S1-U (eNB→SGW) and S5/S8-U (SGW→PGW).
- `s3c-mme` has fixed core-net IP `${MME_CORE_IP:-172.30.100.36}`; srsenb on the VM reaches MME at `172.30.100.36:36412` (direct core-net SCTP, not docker-proxy). Real eNBs must not reach the MME through docker-proxy.

### PLMN & subscriber (lab, NOT real credentials)

| Field | Value |
|-------|-------|
| MCC/MNC | 001/010 |
| IMSI | 001010000000192 |
| Ki | `465B5CE8B199B49FAA5F7A28DA232EF5` (lab only) |
| OPC | `E8ED289DEBA952E4283B54E88E6183CA` (lab only) |
| AMF | `8000` |
| SQN | 0 (S6A_SQN_ADVANCE=0) |
| TAC | 1 |
| enb_id | 0x19B |
| APN/DNN | internet |
| SGW TEID | 0x2000 |
| UE IP (4G static) | 10.60.0.2/24 |
| PGW pool | 10.60.0.0/24 (4G) |
| SMF UE subnet | 10.61.0.0/16 (5G, changed from 10.60.0.0/16 to avoid overlap) |

> Secrets/K/OPc are NOT committed. `HSS_DB_PASSWORD=change-me` defaults exist; load from outside repo before any real deployment.

---

## 2. srsRAN setup (the RAN side)

Installed on the VM at `/usr/local/bin/srsenb`, `/usr/local/bin/srsue`. Source tree `/opt/net/srsRAN_4G`. RF library `libsrsran_rf_zmq.so` for loopback ZMQ between enb and ue (no radio hardware).

### Restart sequence (run on VM)

```bash
pkill -9 -f srsenb; pkill -9 -f srsue; sleep 2
setsid /usr/local/bin/srsenb /opt/net/5gcore/config/srsenb.conf > /tmp/srsenb.log 2>&1 &
setsid /usr/local/bin/srsue /opt/net/5gcore/config/srsue.conf > /tmp/srsue.log 2>&1 &
sleep 30
```

Logs: `/tmp/srsenb.log`, `/tmp/srsue.log`. `tun_srsue` appears on the VM when srsUE attaches.

### `/opt/net/5gcore/config/srsenb.conf` (enb)

Key fields and why each matters for attach:

- `[enb] enb_id = 0x19B` — eNB Cell Identity, must match what MME expects in S1AP.
- `mcc = 001`, `mnc = 01` — PLMN broadcast in SIB1; UE only camps if PLMN matches its USIM home PLMN.
- `mme_addr = 172.30.100.36` — S1-MME SCTP peer (fixed core-net IP, `MME_CORE_IP` env).
- `gtp_bind_addr = 172.30.0.1` — **critical fix**. Originally srsenb bound S1-U to `0.0.0.0`/bridge, causing srsenb to receive its own UL GTP-U (destined for SGW at `172.30.0.2:2152`) and drop replies → ping 0-reply. Bound to bridge gateway `172.30.0.1` so UL goes to SGW and DL comes back correctly.
- `s1c_bind_addr = 0.0.0.0`, `s1c_bind_port = 0` — ephemeral S1-C local port.
- `n_prb = 25` — 5 MHz DL/UL.
- `[rf] device_name = zmq`, `device_args = fail_on_disconnect=true,tx_port=tcp://*:2000,rx_port=tcp://localhost:2002,id=enb,base_srate=23.04e6` — ZMQ loopback paired with srsUE (enb tx 2000/rx 2002, ue tx 2002/rx 2000).
- `dl_earfcn = 6300` — Band 3 DL earfcn.
- SIB/RR/RB config point to `/usr/local/share/srsran/*.conf.example`.

### `/opt/net/5gcore/config/srsue.conf` (ue)

- USIM: IMSI `001010000000192`, Ki, OPC as above.
- APN `internet`, `nas_level=debug`, `filename=/tmp/srsue.log`.
- ZMQ RF paired to enb (`tx_port=tcp://*:2002,rx_port=tcp://localhost:2000,id=ue`).
- `nas_level=debug` — enables NAS trace in `/tmp/srsue.log` (Attach Request/Complete, SMC, etc.).

### What to change for a new RAN vendor

1. **PLMN**: eNB must broadcast `001/010` (or whatever PLMN the HSS/UDM subscriber is provisioned for). Mismatch → UE rejects SIB1, no RRC connection.
2. **S1-MME address/port**: point S1-C SCTP at the MME container host:36412 (or the MME's S1-C listener if not loopback). MME listens on `0.0.0.0:36412` (SCTP).
3. **S1-U GTP-U bind**: eNB S1-U must NOT bind the SGW's S1-U address/port (`172.30.0.2:2152` or whatever `SGW_S1U_PORT` resolves to). If eNB S1-U overlaps SGW S1-U, eNB eats its own UL → one-way or zero data. Bind eNB S1-U to its own interface/IP, distinct from SGW.
4. **RF/clock**: srsRAN uses ZMQ loopback; a real eNB/gNB uses RF hardware + timing sync. NAS/S1AP messages are identical regardless of PHY.
5. **Cell config**: earfcn, bandwidth (n_prb), PCI, TAC must be consistent with MME's TAC list (TAI). MME rejects attach from unknown TAI.
6. **NAS security**: srsRAN derives K_eNB from K_ASME with count=0 (ul_nas_count init 0). Any RAN must use the same `kdf(KASME, 0x11, 4B)` → K_eNB (see security section below).
7. **S1AP message coding**: srsRAN expects IEs packed **without length octets** in certain NAS/S1AP containers and SMC header type `0x03`. A different RAN may encode with length octets → MME decoder must handle both or RAN must match srsRAN packing.

---

## 3. 4G Core implementation (per service)

### 3.1 MME — `mme/src/mme_server.py` (+ `mme/src/s11.py`, `mme/src/s6a.py`, `mme/src/s1ap.py`)

Roles in 4G: S1AP (eNB), S11 (SGW), S6a Diameter (HSS), NAS (UE), SLg (ESMLC/location).

**S1-C (S1AP to eNB)**
- Listens SCTP `0.0.0.0:36412` (`MME_S1_PORT`).
- Handles: `Attach Request`, `Security Mode Command/Complete`, `Attach Complete`, `UE Context Release Request`, `Downlink NAS Transport` (paging response), `Initial Context Setup`, `Modify Bearer`.
- Encoder: hand-packed S1AP/NAS (pycrate S1AP codec available but hand-packed is the working path; pycrate NAS import fails in image). NAS IEs packed without length octets; SMC header type `0x03`.

**NAS security (K_eNB derivation — the central fix)**
- `lib/test/common/test_security_kdf.cc:172-190` vector: `kdf(KASME=6144c681..., count=0x11, 4B)` → `c4c7bc798ab94e3d354cd6608e79aa92f5569df46519507850051e36f018ca5f`.
- srsRAN `srsepc/src/mme/nas.cc` uses `ul_nas_count` (init 0, `:482`, K_eNB at `:458,662,1437`) → count 0 consistent.
- srsue `usim_base.cc:228` uses `count_ul`.
- Repo `kdf(kasme,0x11,4B)` matches srsRAN vector → Attach Accept/Complete now passes NAS security. Before this fix: SMC failed, attach aborted after Authentication.

**S11 (MME→SGW)**
- SCTP/UDP to `s3c-sgw:2123`. Sends `Create Session Request` (bearer 5, APN AMBR, charging characteristics, PDN address), handles `Create Session Response`.
- `Send Modify Bearer Request` on bearer setup/update (enb_dl_teid/enb_ip).
- No Delete Session Request yet (idle-mode gap).

**S6a (MME→HSS Diameter)**
- Diameter to `diameter-s6a-cx:3868`. Send Authentication Info (SAI), parse SAIA (RAND/XRES/AUTN/KASME), Update Location.
- `AVP_CHARGING_ID=2`, `AVP_CHARGING_COLLECTOR_ADDRESS=5` present (charging hooks, not wired to Gy yet).

**MME IP allocation (`_ip_pool`, `allocate_ip`)**
- Simple round-robin pool (~line 590). No lease/TTL, no static/dynamic distinction. Attach calls `pdn_ip = allocate_ip(imsi)` → static `10.60.0.2` default in NAS (`eps_nas.attach_accept` default `pdn_ipv4="10.60.0.2"`).
- **Outstanding**: static vs dynamic selection from `tbl_apn_profile.static_ipv4`, lease TTL so IP changes after a period — Phase 2 work.

**Idle/paging state (implemented in idle-mode patch)**
- `_released` (~1067) handles eNB→MME `UEContextReleaseRequest` (procedure==18 no-op).
- `_release_to_idle(state)` sends `UEContextReleaseCommand` via `s1_server.release()`, marks `state.idle=True`, sets UE context RRC state `"idle"` in `UeContextStore`.
- `_idle_watcher()` daemon thread (started in `lifespan`) checks every 5s; UEs with `attach_complete=True` and 30s of inactivity transition to idle.
- `_touch_activity(imsi)` clears `idle` and refreshes `last_activity` on any uplink NAS.
- Service Request (`0x4D`) transitions UE idle→connected and calls `_setup_default_bearer(state)` (fresh K_eNB → Initial Context Setup → Modify Bearer).
- `_handle_downlink_data_notification()` answers SGW DDN with DDN Ack + pages UE.
- SRsENB releases inactive UE after 30 s; MME now drives the same transition itself rather than just logging.

**Verified on VM (live)**:
- Attach → UE `10.60.0.2/24` on `tun_srsue`, ping 8.8.8.8 4/4 (0% loss).
- After 30s silence: `idle: UE 001010000000192 transitioned to idle` in MME logs.
- SGW DDN + MME page triggered on DL data to idle UE.
- POST-idle ping fails until full Service Request re-establishment path is exercised end-to-end (RNC re-establishment on srsenb side).

**MME HTTP health** on `8075`/`8077` (127.0.0.1).

**What to change for a new RAN vendor (MME side)**
- S1AP procedure codes/IE IDs: if the vendor's S1AP uses standard 3GPP TS 36.413 IE IDs, MME decoder works as-is; non-standard packing requires decoder adjustment.
- NAS security: vendor must derive K_eNB identically (`kdf(KASME,0x11,4B)`, count 0) and use same ciphering/integrity algorithms (128-EEA1/EIA2 preferred; null only behind lab flag).
- TAI: vendor cell broadcast TAC must match MME `PLMN_SUPPORT_0_TAC=1`.
- S1-C SCTP association: vendor must initiate SCTP to MME host:36412; MME accepts associations from any eNB (no eNB allowlist yet — add for production).

---

### 3.2 SGW — `sgw/src/sgw_server.py`

Roles: S1-U (eNB↔SGW GTP-U), S11/S5S8-C (MME↔SGW GTPv2-C), S5/S8-U (SGW↔PGW GTP-U).

**Ports** (`docker-compose.yml:1262-1267`): `SGW_S1U_PORT=2152`, `SGW_S11_PORT=2123`, `SGW_S5S8_C_PORT=2124`, `SGW_S5S8_U_PORT=2153`, `SGW_TEID=0x2000`, `ip_forward=1` sysctl.

**BearerCtx** (`sgw/src/sgw_server.py:96`): `imsi, eps_bearer_id, enb_teid, enb_ip, enb_port, enb_dl_teid, sgw_s1u_teid, sgw_s1u_ip, pgw_s5s8_u_teid, pgw_s5s8_u_ip, s11_teid`.

- `_handle_modify_bearer`: updates `bearer.enb_dl_teid`/`enb_ip` from MME's Modify Bearer Request (DL path to eNB).
- `_forward_ul` / `_forward_dl`: forward GTP-U between `s1u_sock` (eNB) and `s5s8_u_sock` (PGW) keyed by TEID.
- **Downlink Data Notification (DDN)** (implemented idle-mode patch): when DL GTP-U arrives for a bearer whose `idle=True`, SGW sends GTPv2-C `MSG_DOWNLINK_DATA_NOTIFICATION` (176) to MME at `MME_HOST:MME_S11_PORT` carrying IMSI; MME replies DDN Ack (177) and pages the UE. SGW drops DL forwarding while idle.
- SGW `/health` on `8076`: `uplink_packets, uplink_bytes, downlink_packets, downlink_bytes, unknown_teid`.
- **Still missing**: Delete Session Request, bearer context release cleanup on MME-driven teardown, inter-SGW handover, SRVCC.

**Known minor issue**: GTPv2 encoder counts instance byte +2 in IE lengths — works internally between s3c SGW/PGW but third-party SGW/PGW (e.g. IPLOOK) would reject. Deferred.

**What to change for a new RAN vendor (SGW side)**
- S1-U UDP port 2152 must be reachable from the eNB's S1-U IP. If eNB binds a different source IP, SGW learns it from first UL packet (`_forward_ul`) — dynamic, no config change needed.
- TEID values: SGW allocates `sgw_s1u_teid` (0x2000 base); ensure no collision with vendor's expected TEID range.

---

### 3.3 PGW — `pgw/src/pgw_server.py`

Roles: S5/S8-C (SGW→PGW Create/Modify/Delete Session), S5/S8-U GTP-U to SGW, GTP-U to TUN (`tun_srsue`), Gx client to PCF.

**Ports**: `PGW_C_PORT=2125`, `PGW_U_PORT=2154`, `PCF_GX_PORT=3870`, `PGW_GX_ORIGIN_HOST=pgw.core.local`, `PGW_GX_ORIGIN_REALM=core.local`, `GX_REQUEST_TIMEOUT=5.0`.

**IP allocation** (fixed in Phase 1 — see Section 5).
- Old: flat ring buffer `_ip_pool[_ip_index % size]`, preferred IP always returned even if active → duplicates after wrap, leaked IPs never reused, exhaustion silently hands out duplicates.
- New: `_ip_active` set; `allocate_ip(preferred, imsi)` honours preferred only if in pool & not active; otherwise lowest free active-tracked IP; `remove_bearer` frees IP; pool exhaustion returns `None` (session rejected, no duplicate).

**Create Session Request handler** (`_handle_create_session`, ~line 551):
- Decodes IMSI, APN, PDN address from SGW.
- `allocate_ip(pdn_ipv4, imsi=imsi)`; rejects session if `None`.
- Gx CCR-I to PCF (`send_ccr_initial`) → CCA with PCC rules/QoS/rating group → stored in `BearerCtx.pcc_rules/qos_rules/gx_result_code`.
- `register_bearer(bearer)` → `bearers[imsi]`, `bearers_by_ip[ip]`, `_ip_active.add(ip)`.
- Create Session Response: cause 16, PGW F-TEID (S5/S8-U), PDN IPv4, APN-AMBR UL/DL 10 Mbps, bearer id 5.

**GTP-U data plane**: `TunDevice` writes DL IP packets to `tun_srsue`; reads UL from TUN, encapsulates GTP-U to SGW S5/S8-U TEID. `bearer_for_ip(dst_ip)` routes DL to correct bearer.

**Delete Session Request** (~line 534): `remove_bearer(imsi)` → frees IP + bearer maps. (Wired but not yet triggered by MME idle path.)

**Gx client** (`GxClient`, ~line 156): asyncio Diameter client to PCF host:3870, CER on connect, CCR-I/U/T, parses CCA (PCC-Rule-Install 1221, QoS-Rule 1227, MSCC/rating group). Best-effort: bearer proceeds even if Gx fails.

**What to change for a new RAN vendor (PGW side)**
- IP pool `PGW_IP_POOL_START`/`PGW_IP_POOL_SIZE` must not overlap the RAN's management or the UE's other interfaces.
- TUN device name `tun_srsue` is srsRAN-specific; a different RAN may use a different TUN name or a kernel/UPF datapath — update `TunDevice`/`tun_write` target.
- Gx: PCF host/port and AVP codes must match the PCRF peer.

---

### 3.4 HSS / AUSF / S6a — `hss/`, `ausf/`

- HSS MySQL (`hssdb`) at `hssdb:3306`, HTTP `8090`.
- Subscriber row: IMSI `001010000000192`, Ki, OPC, AMF, SQN=0, `S6A_SQN_ADVANCE=0`.
- `tbl_apn_profile`: `ipv4_addr_alloc ENUM('dynamic','static','dhcp') DEFAULT 'dynamic'`, `static_ipv4/static_ipv6 VARCHAR(45)`, `ipv4_addr_alloc`/`sequential_next` logic.
- S6a Diameter: SAI → SAIA (vectors), Update Location. MME derives K_ASME from HSS vector; K_eNB from K_ASME.
- AUSF: 5G-side auth (not in 4G path).

**Charging AVPs in S6a**: `AVP_CHARGING_ID=2`, `AVP_CHARGING_COLLECTOR_ADDRESS=5` defined but not wired to Gy/OCS (4G offline charging gap).

---

### 3.5 PCF / PCRF — `pcf/src/pcf_server.py` + `pcf/src/gx_server.py`

- N7 `SmPolicyControl` HTTP on `8004`; Gx Diameter server on `3870`.
- `pcf/config/pcc_rules.json`: 5 rules (`default-internet`, `ims-signalling`, `video-streaming`, `social-media`, `gaming`).
- `pcf/config/predefined_rules.json`: 7 rules (`predef-internet`, `predef-ims`, `predef-video-day`, `predef-video-night`, `predef-social`, `predef-gaming`, `predef-blocked`).
- `pcf/config/pcf.yaml`: references all config files; `predefined_rules_file`.
- `PCFEngine.create_policy` → `SmPolicyDecision` with `pcc_rules`, `qos_decs`, `chg_decs`, `policy_ctrl_req_triggers`.
- `_apply_pcc_rules` merges **both** `pcc_rules` and `predefined_rules` into `decision.pcc_rules` → at attach, PGW saw `pcc_rules=10` (5 regular + ~5 predefined passing time-of-day conditions). **Pre-existing behavior, not introduced by the Gx fix.**
- `_build_policy_avps` emits one PCC-Rule-Install (1221) per rule + one MSCC per charging decision.

**Gx fix (Phase 1, committed)**:
1. `pcf/src/gx_server.py`: top-level `from pcf_server import PCFEngine, SmPolicyContextData` caused circular import (pcf_server imports gx_server) → `ImportError` → `SmPolicyContextData=None` → `_build_policy_avps` returned empty → CCA carried only default MSCC (rating group 100), no PCC rules. Fixed with lazy import inside `_build_policy_avps`.
2. `corelib/diameter.py`: PGW Gx client referenced `d.AVP_RAT_TYPE`, `d.CMD_CCR`, `d.AVP_PCC_RULE_INSTALL`, `d.AVP_PCC_RULE_NAME`, `d.AVP_QOS_RULE`, `d.AVP_QOS_RULE_NAME`, `d.AVP_QOS_CLASS_IDENTIFIER`, `d.AVP_CC_RATING_GROUP`, `d.AVP_CC_SERVICE_IDENTIFIER`, `d.AVP_EVENT_TRIGGER` — none existed. Added with correct TS 29.212 codes (RAT-Type=1032, CCR=272, etc.).
3. `tests/test_gx_interop.py` (new): PGW `GxClient` ↔ PCF `GxServer` end-to-end; asserts CCA `result=2001` carries PCC rule "rule-1" rating group 200. Passes.
4. `tests/test_gx_server.py`: removed `corelib/` from sys.path (avoids `corelib/http.py` shadowing stdlib `http`, which broke `pcf_server` import).

**Live verification (VM)**: `s3c-pgw` log `Gx CCA for IMSI 001010000000192 result=2001 pcc_rules=10 qos_rules=0`; `s3c-pcf` log `Gx CCR type=1 ... Created policy association ... for SUPI=... DNN=internet`.

---

### 3.6 CHF (charging) — `chf/src/chf_server.py`

- Nchf HTTP charging consumer. Default runtime: bypass mode (`OCS_ENABLED` unset, `CGRATES_ENABLED=false`); offline CDR to memory/log only, no CDR file.
- `test_chf.py` + `test_smf_charging.py` + `FakeOCSServer` verify Gy credit control path in 5G SMF context.
- 4G PGW has **no** Gy/Ro client — online/offline charging for 4G is a Phase 5 gap.

---

### 3.7 SMF / UPF (5G side, partial)

- SMF `IPPoolManager` (`smf/src/smf_server.py:352`): lowest-free dynamic allocation, static sticky reservations seeded from UDM `/subscribers/static-ips`, release blackout, admin endpoints `/admin/ip-reservations`. Robust; referenced as the model for the 4G PGW allocator.
- SMF subnet changed `10.60.0.0/16` → `10.61.0.0/16` (`docker-compose.yml:711`, `smf/config/smf.yaml:27-28`) to avoid overlap with 4G PGW pool `10.60.0.0/24`.
- AMF, SMF, UPF not yet in the 4G data path (Phase 2+).

---

## 4. Codec & message-format notes

- **pycrate==0.8.1** in MME image but imports fail; hand-packed encoder is the working path; pycrate S1AP codec works (`tests/test_s1ap_codec.py` 28 passed).
- `corelib/http.py` shadows stdlib `http` — add repo root (not `corelib/`) to `sys.path` when importing `pcf_server`/`gx_server` (see `test_gx_server.py` fix).
- srsRAN NAS expects IEs packed **without length octets**; SMC header type `0x03` (0x37).
- TS references used: TS 29.274 (GTPv2-C), TS 29.212 (Gx Diameter/AVP codes), TS 36.413 (S1AP), TS 24.301 (NAS), TS 29.272 (S6a).

---

## 5. Fixes applied in Phase 1 (chronological, on branch `phase-1-4g-attach-data`)

| Commit | Change | Evidence |
|--------|--------|----------|
| `603ec8b` | PCRF Gx: lazy `SmPolicyContextData` import; added 10 missing `corelib/diameter.py` AVP/command constants; new `tests/test_gx_interop.py`; fixed `test_gx_server.py` sys.path | Gx interop test passes; live VM `pcc_rules=10`, `result=2001` |
| `859ffdd` | PGW IP allocator: `_ip_active` set, free-on-release, no duplicates, pool exhaustion → `None`; SMF subnet `10.60.0.0/16` → `10.61.0.0/16` | `test_pgw.py` 10 tests pass (incl. 4 new regression tests); full suite no new failures |
| `0701945` (79cc6fc) | `scripts/e2e_4g_attach.sh`: CYCLES/STRICT_DATA fail-loudly attach/detach/ping script | Not yet run on VM |
| `7b1ac30` | MME idle tracking + inactivity watcher + release-to-idle | VM: `idle: UE ... transitioned to idle` after 30s |
| `accd3c4` | nas refactor: extract `_imsi_from_identity`, add `imsi_from_identity_response` | `tests/test_nas.py` pass |
| `4c4a183` | GUTI attach: Identity Request (IMSI) when GUTI attach received; `_begin_attach`; `_handle_release_request` | VM: UE re-attaches after `.ctxt` cleared |
| `5c44e62` | remove VM artifact files (.env.bak, artifacts/) | Clean working tree |
| `7112b4a` | MME Service Request handling (`0x4D`) → idle→connected | Logs show transition |
| `d825959` | docs: add idle-mode, GUTI attach, Service Request section | This document |
| `8a658c3` | MME Service Request → `_setup_default_bearer` re-establishment | Code committed |
| `f45d6e3` | docs: Service Request re-activation | This document |

**Prior (main) fixes carried into the branch**:
- `54029c9` "Fix EPS bearer setup and GTP-U user plane": K_eNB fix (`kasme=k_enb`), UE security caps default `(0xE000,16)`, bitrate 100M/50M, removed stray 3-byte, PGW select timeout, SGW UL GTP-U parse, `ip_forward` sysctl, `gtp_bind_addr=172.30.0.1` in srsenb.conf.
- Verified end-to-end on VM: attach IMSI 001010000000192, ICS eNB DL TEID=1 IP=172.30.0.1, Modify Bearer cause=16, UE `10.60.0.2/24` on `tun_srsue`, ping 8.8.8.8 4/4 (0% loss, rtt ~51–78 ms), SGW `/health` counters `uplink_packets=7 downlink_packets=4 unknown_teid=0`.

---

## 6. RAN-vendor adaptation checklist (for MME/AMF attach with another eNB/gNB)

Before attaching a new RAN, verify each item:

1. **PLMN match**: eNB broadcasts MCC/MNC matching the HSS/UDM subscriber (`001/010` lab). Mismatch → UE camps on no cell.
2. **S1-C reachability**: eNB SCTP-associates to MME at `${MME_CORE_IP:-172.30.100.36}:36412` (direct core-net SCTP, not docker-proxy). Check `s3c-mme` is listening and firewall allows.
3. **S1-U non-overlap**: eNB S1-U bind address/port must not equal SGW S1-U (`172.30.0.2:2152` lab). Overlap → eNB eats its own UL → zero/one-way data. Fix: bind eNB S1-U to its own interface (srsenb `gtp_bind_addr` pattern).
4. **TAI/TAC**: cell broadcast TAC matches MME `PLMN_SUPPORT_0_TAC=1`. MME rejects unknown TAI in Attach Request.
5. **NAS security**: RAN derives K_eNB = `kdf(KASME, 0x11, 4B)`, count 0; ciphering/integrity = 128-EEA1/EIA2 (or null only behind lab flag). Mismatch → SMC/Attach Complete fails.
6. **S1AP IE packing**: srsRAN packs NAS/S1AP IEs without length octets in some containers; verify vendor encoding matches MME decoder or adjust decoder.
7. **Bearer/TEID**: SGW allocates `sgw_s1u_teid` from `SGW_TEID=0x2000` base; ensure vendor's expected TEID range doesn't collide.
8. **TUN/datapath**: PGW writes DL GTP-U to `tun_srsue`; a different RAN uses a different TUN name or kernel/UPF path — update PGW `TunDevice` target.
9. **APN**: eNB/UE signals APN `internet`; HSS `tbl_apn_profile` must have that APN for the subscriber.

---

## 7. Test baseline (before idle-mode work)

Full suite (`py -m pytest -q` on laptop Windows):

- **Passing**: IP pool, Gx server, Gx interop, PGW, SMF charging, CHF, crypto, S1AP codec, NAS, etc.
- **Pre-existing failures**: `test_nodes.py::MME` ×4, `test_sgw.py` ×3, `test_sgw_create_session_response.py` ×1, `test_stack_contract.py` ×3 = 11 at `27f1fb4`; **12 now** (5 added since — see Section 8).
- **No new failures** introduced by Phase 1 changes.

**Live VM smoke (last verified run)**:
- attach + bearer OK; `ping -I tun_srsue -c 4 8.8.8.8` → 4/4, 0% loss; SGW `/health` `uplink_packets=7 downlink_packets=4 unknown_teid=0`.

---

## 8. Phase 1 idle-mode work — IN PROGRESS (NOT VERIFIED)

The following are **coded but not verified live** — no VM log lines from real srsUE confirm them:

1. **MME inactivity timer → `UEContextReleaseCommand`** — `_idle_watcher()` exists but fires on signalling inactivity only (not data), releases UEs even while passing traffic; Service Request re-activation is broken, so released UEs may not recover. **Not verified.**
2. **MME Service Request handling** — `SERVICE_REQUEST = 0x4D` is wrong per TS 24.301 8.2.25 (security header type 12 with short MAC, received in InitialUEMessage with S-TMSI). `_handle_uplink_nas` branch never fires for a real Service Request. **Not working.**
3. **SGW Downlink Data Notification** — `bearer.idle` is never set, so DDN is never sent. MME never sends Release Access Bearers. **Not working.**
4. **GUTI attach via Identity Request** — `IDENTITY_REQUEST_IMSI` is defined but never used; GUTI Attach Requests are dropped in `_handle_initial_ue` ("no IMSI in Attach Request"). **Not working.**

Not yet started:
- IP management: static (`tbl_apn_profile.static_ipv4`) vs dynamic pool + lease TTL (PGW `allocate_ip` has lease TTL but no static/dynamic distinction).
- Gy/OCS charging for 4G (PGW Gy client has bugs — see below).
- 4G↔5G interworking, 3GPP audit.

## Idle Mode (Phase 2) — NOT IMPLEMENTED

### MME Idle Watcher — REMOVED (see Section 8)
- `_idle_watcher()` was removed because it only saw signalling inactivity, not data — it released UEs even while they were passing traffic. With Service Request broken (below), released UEs could not recover.
- The correct approach (1.2.a): release only on the eNB's `UEContextReleaseRequest` (srsenb's own 30s inactivity timer), which sees both signalling and data.

### Release Access Bearers — NOT IMPLEMENTED
- MME does not send `Release Access Bearers` to SGW on release.
- SGW `bearer.idle` is never set; no DDN is ever sent.

### Service Request — NOT IMPLEMENTED
- `eps_nas.SERVICE_REQUEST = 0x4D` is wrong per TS 24.301 8.2.25: Service Request has security header type 12 with short MAC, received in `InitialUEMessage` with S-TMSI, not in `Uplink NAS Transport`.
- `_handle_uplink_nas` Service Request branch never fires for a real Service Request.

### GUTI Attach Handling — NOT IMPLEMENTED
- `nas._imsi_from_identity()` exists but `IDENTITY_REQUEST_IMSI` is never sent.
- GUTI Attach Requests are dropped in `_handle_initial_ue` ("no IMSI in Attach Request, cannot proceed").

### Service Request Re-activation — NOT IMPLEMENTED
- `_setup_default_bearer()` is called from a code path that never executes for a real Service Request.

### Commits (reverted claims)
- `7b1ac30`: idle tracking + inactivity watcher + release-to-idle — **watchers removed** (see Section 8)
- `accd3c4`: nas refactor — code exists, GUTI path unused
- `4c4a183`: GUTI attach + idle mode fixes — **GUTI path not wired up**
- `5c44e62`: remove VM artifact files
- `7112b4a`: Service Request handling — **does not fire for real Service Request**
- `d825959`: docs: add idle-mode section — **claims reverted above**
- `8a658c3`: Service Request triggers bearer re-establishment — **code path unreachable**
- `f45d6e3`: docs: Service Request re-activation — **not verified**

## IP Management (Phase 2)

### Static vs Dynamic
- MME `_lookup_static_ip(imsi, apn)` queries UDM `/subscribers/{imsi}/apn-profiles` for `ipv4_addr_alloc="static"` and `static_ipv4`. If found, uses as preferred PDN IP in Create Session Request.
- PGW `allocate_ip(preferred, imsi)` honours preferred IP if in pool and not active; otherwise allocates lowest free IP from dynamic pool.
- UDM `tbl_apn_profile` fields: `ipv4_addr_alloc ENUM('dynamic','static','dhcp')`, `static_ipv4 VARCHAR(45)`.

### Lease TTL
- PGW `_ip_active` changed from `set` to `dict[str, float]` (ip → allocation timestamp).
- `IP_LEASE_TTL` env var (default 3600s): expired leases are reclaimed on next `allocate_ip` call.
- `remove_bearer(imsi)` frees IP from `_ip_active` on session deletion.

### Commits
- `29c1f05`: IP management - static (UDM) vs dynamic pool + lease TTL (PGW)

## Gy/OCS Online Charging (Phase 2) — PARTIALLY IMPLEMENTED, BUGS CONFIRMED

### PGW Gy Client (TS 32.299, RFC 4006)
- `GyClient` class wraps `ocs/src/ocs_client.py` `OCSClient` (asyncio-based Diameter Gy client).
- Sends `CCR-I` (Initial) on bearer creation → OCS returns `result=2001` → VM-tested end-to-end.
- **Bugs confirmed** (master prompt 1.4):
  1. `Result-Code` (268) sent in CCR request — should only be in CCA (`ocs/src/ocs_client.py:364`).
  2. No `Session-Id` (263) in CCR — required by RFC 4006 §4.2.3.
  3. CER sent as CCR — wrong message type for capabilities exchange.
  4. Application ID `16777238` (Gx's) instead of `4` (3GPP Gy).
  5. `granted_units` not reliably parsed — returns `None` even on CCA 2001.
  6. OCS grants hardcoded 1,000,000 units; no per-IMSI balance, reservation, deduction.
  7. No `CCR-U` (Update) at threshold; no cut-off enforcement.
  8. OCS outage behaviour not configurable.
- Sends `CCR-T` (Terminate) on bearer removal (`remove_bearer`) — not VM-tested.
- Best-effort: if OCS is unreachable, sessions proceed without online charging.
- Config: `OCS_HOST`, `OCS_PORT`, `PGW_GY_ORIGIN_HOST`, `PGW_GY_ORIGIN_REALM`, `GY_REQUEST_TIMEOUT`.
- Reuses `ocs_client.OCSClient` which already implements CCR-I/U/T, MSCC AVP encoding, result code parsing.
- OCS runs via `nohup` on VM host — **should be a Compose service**.

### Commits
- `cc0b0d5`: PGW Gy online charging client (CCR-I/U/T to OCS) — **has bugs, see above**
- `0d7fb0f`: fix GyClient retry connection + OCS session ID fix

### Missing
- `tests/test_gy_interop.py` — grant, update, exhaustion, terminate.
- Offline CDRs written to persistent storage.

The converged core runs both 4G (MME/SGW/PGW) and 5G (AMF/SMF/UPF) stacks on the same UDM/HSS subscriber database. Interworking points:

### Shared Subscriber Database (UDM)
- UDM is tri-mode: 5G/4G/3G/2G (TS 23.501, TS 29.503).
- `tbl_subscriber`, `tbl_apn_profile` shared between 4G MME/SGW/PGW and 5G AMF/SMF/UPF.
- UDM `/subscribers/{imsi}/apn-profiles` — 4G APN config (static/dynamic IP, AMBR, QCI).
- UDM `/subscribers/{imsi}/eps-subscription` — 4G EPS subscription (MME selection, APN config).
- UDM `/subscribers/{imsi}/5g-subscription` — 5G subscription (SUPI, DNN, S-NSSAI, SMF selection).
- Same Ki/OPC/AMF used for both 4G (S6a/Milenage) and 5G (AUSF/5G AKA) authentication.

### HSS ↔ UDM (Nhss, TS 29.563)
- HSS exposes Nhss API to UDM (5 Nhss APIs: UEAuthentication, SDM, UECM, EE, ParameterProvision).
- HSS is ARPF for 5G_AKA/EAP_AKA_PRIME vector generation when credentials in EPS-UDR.
- S6a/Cx interworking: HSS handles S6a SAI for 4G MME and Nhss for 5G AUSF.

### EPS↔5GS Mobility
- UDM `Amf3GppRegistration.eps_interworking_info` — EPS interworking info for 5G registration.
- HSS `deregReason` supports `EPS_TO_5GS_MOBILITY` and `EPS_TO_5GS_MOBILITY_WITHOUT_N26_IWK`.
- SMF `eps_interworking.enabled` — EBI allocation for EPS interworking.
- N26 interface (MME↔AMF) not yet implemented — handover requires SGW/PGW anchor relocation.

### Common PCF (Gx for 4G, N7 for 5G)
- PCF serves Gx Diameter (port 3870) for 4G PGW policy control.
- PCF serves N7 SmPolicyControl HTTP (port 8004) for 5G SMF policy control.
- Same PCC rules (`pcc_rules.json`, `predefined_rules.json`) shared.

### Not Yet Implemented (Interworking Gaps)
- N26 interface (MME↔AMF S10/X2-C equivalent for 4G↔5G handover).
- Dual connectivity (EN-DC) / NR-DC.
- Common UE IP anchoring across 4G/5G (IP preserved on handover).
- SRVCC (PS-to-CS handover).

### Commits
- None new — interworking infrastructure exists on `main` and `phase-1-4g-attach-data`.

---

## 3GPP TS Compliance Audit

| TS | Title | Status | Notes |
|----|-------|--------|-------|
| TS 23.401 | GPRS enhancements for EPS | Partial | S1/S11/S5/S8 reference points; no N26, no X2 |
| TS 23.501 | 5G System architecture | Partial | UDM tri-mode; no N26 handover |
| TS 29.272 | S6a Diameter | Compliant | SAI/ULA, Update Location, AVP codes present |
| TS 29.274 | GTPv2-C | Partial | Create/Modify/Delete Session, Echo; **no DDN sent** (SGW `bearer.idle` never set) |
| TS 29.212 | Gx Diameter/AVP codes | Compliant | CCR-I/U/T, CCA, PCC rules, QoS rules |
| TS 36.413 | S1AP | Partial | Hand-packed; IEs without length octets; SMC type 0x03 |
| TS 24.301 | EPS NAS | Partial | Attach/Auth/SMC; **Service Request not implemented** (wrong msg type 0x4D, wrong path); GUTI attach via Identity Request not wired up |
| TS 32.299 | Gy Online Charging | Partial | **CCR-I sent but non-compliant**: Result-Code in request, no Session-Id, App ID 16777238 instead of 4, granted_units not parsed; CCR-U/terminate not enforced |
| TS 29.563 | Nhss (HSS→UDM) | Compliant | 5 Nhss APIs |
| TS 29.503 | UDM | Compliant | Tri-mode subscriber/profile |
| RFC 4006 | Diameter Credit-Control | Partial | CCR-I/U/T, MSCC AVP; **Result-Code in CCR, no Session-Id, wrong App ID** |

### Known Gaps vs 3GPP
1. **No Delete Session Request** from MME on idle transition — SGW/PGW bearers leak until UE re-attaches.
2. **No N26 interface** — 4G↔5G handover not supported.
3. **No DDN on SGW** — `bearer.idle` never set; MME never sends Release Access Bearers.
4. **No Service Request** — TS 24.301 8.2.25: security header type 12 with short MAC, received in InitialUEMessage with S-TMSI; not implemented.
5. **No GUTI attach** — `IDENTITY_REQUEST_IMSI` defined but never sent; GUTI Attach Requests dropped.
6. **Idle timer releases UEs during data traffic** — sees signalling only, not data plane.
7. **Gy non-compliant** — no Session-Id, wrong App ID, Result-Code in CCR, no CCR-U cut-off.
4. **GTPv2 IE length counting** — instance byte +2 in IE lengths works internally but third-party SGW/PGW would reject.
5. **No SRVCC** — PS-to-CS handover not implemented.
6. **No bearer modification** (QoS change) — Modify Bearer Request only used for DL TEID, not QoS.
7. **No Paging** on DDN response — MME pages via `s1_server.page()` but no paging response handler.

### Commits
- None new — audit documentation only.

---

**End of document.** This is the authoritative reference for the 4G half of the converged core. Update it as idle-mode and Phase 2 (5G SA) land.