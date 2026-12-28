# Status

| ID | Item | Status | Commit | Evidence | Date |
|---|---|---|---|---|---|
| A0 | Baseline | coded | e1c9477 | VM: 5G NFs up; no UERANSIM in repo; PLMN_MNC read by udm/ausf/amf/amf; AMF_SCP_ADDR default scp5g vs s3c-scp | 2026-12-28 |
| A1 | SMF_UE_SUBNET | coded | f3abac8 | UPF default 10.61.0.0/16; SMF_UE_SUBNET removed; test reads source | 2026-12-28 |
| A2 | Registration | coded | a93bfc1 | PLMN_MNC=01, UERANSIM templates added | 2026-12-28 |
| A3 | PDU session | not started | - | - | - |
| A4 | Policy from PCF | not started | - | - | - |
| A5 | PDU release/dereg | not started | - | - | - |
| A6 | Idle/service/paging | not started | - | - | - |
| A7 | Charging Nchf | not started | - | - | - |
| A8 | e2e_5g_attach.sh | not started | - | - | - |

## Known gaps
- MME paged a UE that was already reconnecting
- One ping of four lost in an idle wake-up test (cause unknown)
- MME loses sessions on restart

## UERANSIM (A0)
- Reuse /opt/net/free5gc-compose; do not create a second setup.
- Start: UERANSIM_CONFIG_DIR=/opt/net/free5gc-compose/configs /opt/net/free5gc-compose/start-ueransim.sh
- Stop: /opt/net/free5gc-compose/stop-ueransim.sh
- Configs use MCC 001, MNC 01, SST 1, SD 010203, DNN internet, ngapIp 127.0.0.1, gtpIp 172.30.0.1.
- Core defaults to MNC 010. NFs reading PLMN_MNC: s3c-udm, s3c-ausf, amf, s3c-amf. Mismatch breaks registration (5G-AKA, GUAMI, TAI, PLMN support).

## AMF_SCP_ADDR
- Default scp5g; service is s3c-scp (profile "scaffold"). On fresh install AMF cannot reach SCP unless scaffold profile is enabled.

## Known gaps (A8)
- gNB reaches AMF through docker-proxy (SCTP). Propose direct path like 4G MME fix; not changed yet.
- test_handler_exception_does_not_kill_listener (test_upf_pfcp_server.py): not observed flaky on this platform.
