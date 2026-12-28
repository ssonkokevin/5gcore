# Status

| ID | Item | Status | Commit | Evidence | Date |
|---|---|---|---|---|---|
| A0 | Baseline | coded | e1c9477 | VM: 5G NFs up; no UERANSIM in repo; PLMN_MNC read by udm/ausf/amf/amf; AMF_SCP_ADDR default scp5g vs s3c-scp | 2026-12-28 |
| A1 | SMF_UE_SUBNET | coded | f3abac8 | UPF default 10.61.0.0/16; SMF_UE_SUBNET removed; test reads source | 2026-12-28 |
| A2 | Registration | not started | - | - | - |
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
