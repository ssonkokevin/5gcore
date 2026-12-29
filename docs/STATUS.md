# Status

| ID | Item | Status | Commit | Evidence | Date |
|---|---|---|---|---|---|
| A0 | Baseline | coded | e1c9477 | VM: 5G NFs up; no UERANSIM in repo; PLMN_MNC read by udm/ausf/amf/amf; AMF_SCP_ADDR default scp5g vs s3c-scp | 2026-12-28 |
| A1 | SMF_UE_SUBNET | coded | f3abac8 | UPF default 10.61.0.0/16; SMF_UE_SUBNET removed; test reads source | 2026-12-28 |
| A2 | Registration | passed on VM | c20e45c | First registration passed on VM (81f0bde). VM 2026-12-29 at c20e45c: GUTI re-registration, 5 cycles, 0% ping loss, 5 Identity Requests, allocated_count 1 | 2026-12-29 |
| A3 | PDU session | passed on VM | 81f0bde | VM: ping 4/4, DNS rcode=0 answers=2, HTTP 301, IP pool 10.61.0.0/16 allocated | 2026-12-28 |
| A4 | Policy from PCF (step 1: session AMBR UL/DL only) | coded, NOT TESTED ON VM | a336755 (fix on a93c592) | a336755 fixes NAS DL-first order and 1/4/16/64/256 unit steps (a93c592 had UL-first and wrong units); A4 tests now decode with pycrate, 9/9 pass (tests/test_a4_ambr.py). Peer full-suite run: 7 known failures (pgw_uplane passed there); local full-suite rerun did not finish in 10 min on a known intermittent test, so no new local full count. AMBR UL/DL PCF->SMF->AMF (NAS unit/value + NGAP bps)->UPF PFCP QER MBR; 1 Gbps fallback; static authSessAmbr removed from default rule. 5QI/ARP/extra QoS deferred (out of scope step 1). VM test prepared, not run (awaiting user) | 2026-12-29 |
| A5 | PDU release/dereg | passed on VM | 4d0b0bd | VM 2026-12-29: deregistration allocated_count 1->0 (190852a). PDU Session Release (4d0b0bd), 3 cycles: Release Request and Complete, IP changed (.6/.7/.8), allocated_count 1, 0% ping loss. NAS DL NAS Transport 0x2E (08c7562) VM-passed: Accept received, ping 0% loss; with SMF stopped AMF rejects 5GSM cause 111 and UE retries ~1/s; after SMF restart session up, allocated_count 1 | 2026-12-29 |
| A6 | Idle/service/paging | not started | - | - | - |
| A7 | Charging Nchf | blocked | - | UPF rejects PFCP Update URR (only Update FAR handled); volume quota cannot be programmed | 2026-12-28 |
| A8 | e2e_5g_attach.sh | not started | - | - | - |

## Known gaps
- MME paged a UE that was already reconnecting
- One ping of four lost in an idle wake-up test (cause unknown)
- MME loses sessions on restart
- UPF rejects PFCP Update URR (only Update FAR handled); volume quota cannot be programmed. Blocks A7.
- AMF does not send UEContextReleaseCommand after a gNB-initiated UEContextReleaseRequest (TS 38.413 8.3).
- PDU Session Establishment Accept and Reject: now sent inside DL NAS Transport with 5GSM EPD 0x2E. Verified on VM (08c7562).
- When the SMF is down, AMF rejects PDU session establishment with 5GSM cause 111 and the UE retries about every second (no back-off).
- GET /subscribers/{imsi} on s3c-udm returned HTTP 500 on the VM (2026-12-28); cause unknown.
- gNB reaches AMF through docker-proxy (SCTP). Propose direct path like 4G MME fix; not changed yet.
- test_handler_exception_does_not_kill_listener (test_upf_pfcp_server.py): not observed flaky on this platform.

## UERANSIM (A0)
- Reuse /opt/net/free5gc-compose; do not create a second setup.
- Start: docker start ueransim-gnb, then docker start ueransim-ue.
- Stop: docker stop ueransim-ue ueransim-gnb.
- Configs: /opt/net/free5gc-compose/config (gnbcfg.yaml, uecfg.yaml), host network, free5gc/ueransim:v4.3.0.
- Configs use MCC 001, MNC 01, SST 1, SD 010203, DNN internet, ngapIp 127.0.0.1, gtpIp 172.30.0.1.
- Core defaults to MCC 001, MNC 01 (.env.example). NFs reading PLMN_MNC: s3c-udm, s3c-ausf, amf, s3c-amf. Core uses MNC 010 while UERANSIM uses 01 breaks registration (5G-AKA, GUAMI, TAI, PLMN support).

## AMF_SCP_ADDR
- Default scp5g; service is s3c-scp (profile "scaffold"). AMF code (amf/src/amf_server.py:83-93): USE_SCP defaults False, so AMF connects directly to NRF_ADDR (s3c-nrf:8000). Registration does NOT need AMF_SCP_ADDR unless AMF_USE_SCP=true.

## 5G test totals
- Suite: 1089 tests, 8 failures, 0 errors, 8 skipped (same failures as main: 4 test_nodes.py + 3 test_stack_contract.py + 1 flaky test_mme_lppa.py)