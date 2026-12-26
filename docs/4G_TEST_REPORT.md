# 4G E2E Test Report

**Commit:** f7051fa (step 1.2 fix 7)
**Branch:** phase-1-4g-attach-data
**Date:** 2026-12-26
**Environment:** VM `root@onboarding:/opt/net/5gcore`, Docker Compose + srsRAN 26.10
**IMSI:** 001010000000192

## Results

| Test | Result | Evidence |
|------|--------|----------|
| Attach and ping | Pass | `ping -I tun_srsue -c 4 8.8.8.8` → 4/4 replies, 0% loss, UE IP `10.60.0.2` |
| Paging | Pass | MME logged `Paging sent for IMSI 001010000000192, identity=s-tmsi, ue_index=192`; Service Request followed 0.23s later (short MAC verified, K_eNB derived from uplink NAS COUNT=2) |
| Detach | Pass | SGW logged `forwarded Delete Session Request to PGW-C`; PGW logged `Delete Session Response`; PGW `/bearers` shows `{"bearers": [], "count": 0}` |

## Notes

- Paging after attach uses S-TMSI with UE Identity Index = IMSI mod 1024 (192 for this IMSI), per TS 36.304 7.1.
- Service Request uses short MAC (0xC7) per TS 24.301 9.9.3.28; K_eNB derived from uplink NAS COUNT.
- Detach now forwards Delete Session to PGW-C on S5/S8; PGW sends Gx CCR-T (result code logged) and Gy CCR-T, frees the IP.
- Gx CCR-T send and CCA result are now logged in `pgw/src/pgw_server.py` (`send_ccr_terminate`).

## Open items (not addressed in this commit)

- Second paging after Service Request: need to confirm S-TMSI survives re-creation of S1Ue in `_begin_service_request`.
- GUTI attach: crashes with NameError; has never passed on VM.
- e2e script: leak/DNS checks do not yet test what they claim (no `nef` service exists).
