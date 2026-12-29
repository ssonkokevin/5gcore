# Status

| ID | Item | Status | Commit | Evidence | Date |
|---|---|---|---|---|---|
| A0 | Baseline | coded | e1c9477 | VM: 5G NFs up; no UERANSIM in repo; PLMN_MNC read by udm/ausf/amf/amf; AMF_SCP_ADDR default scp5g vs s3c-scp | 2026-12-28 |
| A1 | SMF_UE_SUBNET | coded | f3abac8 | UPF default 10.61.0.0/16; SMF_UE_SUBNET removed; test reads source | 2026-12-28 |
| A2 | Registration | coded | this commit | First registration passed on VM (81f0bde). Re-registration with 5G-GUTI FAILED on VM at 190852a (2026-12-29: AMF dropped the request). Identity Request fix unit-tested, not tested on VM | 2026-12-29 |
| A3 | PDU session | passed on VM | 81f0bde | VM: ping 4/4, DNS rcode=0 answers=2, HTTP 301, IP pool 10.61.0.0/16 allocated | 2026-12-28 |
| A4 | Policy from PCF | not started | - | - | - |
| A5 | PDU release/dereg | passed on VM | 190852a | VM 2026-12-29: allocated_count 1->0, Deregistration Accept, SM context released. PDU Session Release without deregistration coded, not VM-tested | 2026-12-29 |
| A6 | Idle/service/paging | not started | - | - | - |
| A7 | Charging Nchf | blocked | - | UPF rejects PFCP Update URR (only Update FAR handled); volume quota cannot be programmed | 2026-12-28 |
| A8 | e2e_5g_attach.sh | not started | - | - | - |

## Known gaps
- MME paged a UE that was already reconnecting
- One ping of four lost in an idle wake-up test (cause unknown)
- MME loses sessions on restart
- UPF rejects PFCP Update URR (only Update FAR handled); volume quota cannot be programmed. Blocks A7.
- AMF does not send UEContextReleaseCommand after a gNB-initiated UEContextReleaseRequest (TS 38.413 8.3).
- PDU Session Establishment Accept and Reject are sent without DL NAS Transport and with 5GSM protocol discriminator 0xEE (TS 24.007 has 0x2E). The VM UERANSIM accepts it; newer UERANSIM source and real phones are expected not to.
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
- Suite: 1080 tests, 8 failures, 0 errors, 8 skipped (same failures as main: 4 test_nodes.py + 3 test_stack_contract.py + 1 flaky test_mme_lppa.py)
