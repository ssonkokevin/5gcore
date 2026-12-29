# Status

| ID | Item | Status | Commit | Evidence | Date |
|---|---|---|---|---|---|
| A0 | Baseline | coded | e1c9477 | VM: 5G NFs up; no UERANSIM in repo; PLMN_MNC read by udm/ausf/amf/amf; AMF_SCP_ADDR default scp5g vs s3c-scp | 2026-12-28 |
| A1 | SMF_UE_SUBNET | coded | f3abac8 | UPF default 10.61.0.0/16; SMF_UE_SUBNET removed; test reads source | 2026-12-28 |
| A2 | Registration | passed on VM | c20e45c | First registration passed on VM (81f0bde). VM 2026-12-29 at c20e45c: GUTI re-registration, 5 cycles, 0% ping loss, 5 Identity Requests, allocated_count 1 | 2026-12-29 |
| A3 | PDU session | passed on VM | 81f0bde | VM: ping 4/4, DNS rcode=0 answers=2, HTTP 301, IP pool 10.61.0.0/16 allocated | 2026-12-28 |
| A4 | Policy from PCF (step 1: session AMBR UL/DL only) | passed on VM | 32f2ae1 | VM 2026-12-29 at 32f2ae1: ps-list ambr up[5Mb/s] down[20Mb/s]; download 2461942 B/s; upload 613999 B/s (temporary PCF authSessAmbr 5M/20M, reverted); ps-release 1 -> Release Complete, UE re-created session 1 at 10.61.0.3, allocated_count 1 (blackout 1), ping 4/4. 5QI/ARP/extra QoS deferred (out of scope step 1). Code: a336755 (NAS DL-first + 1/4/16/64/256 units, pycrate tests 9/9) | 2026-12-29 |
| A5 | PDU release/dereg | passed on VM | 32f2ae1 | VM 2026-12-29 at 32f2ae1: 10/10 ps-release 1 cycles -> 1 session, allocated_count 1 each, final ping 4/4 (0% loss); UE re-establishes its configured session after each release (new IP .3, pool blackout 1). Deregistration evidence stays 190852a (pool 1->0). Earlier 3-cycle evidence (4d0b0bd) superseded | 2026-12-29 |
| A6 | Idle/service/paging | idle retention coded+unit-tested; release command VM-verified | 77dd27e (VM evidence 7bd2d96) | VM 2026-12-29 at 7bd2d96: nr-gnb CLI `ue-release 2` -> AMF got UEContextReleaseRequest (radioNetwork/unspecified), released 1 SMF session, received UEContextReleaseComplete; gNB ue-count 0; pool allocated_count 0; AMF log shows UEContextReleaseCommand received by gNB (TS 38.413 8.3). Unit tests at 77dd27e: 6 passed (retention, GUTI keying after reassociation, repeat-release no-op, re-registration/deregistration release with no IP leak, >300 s idle survival) plus the existing release-command test. Idle retention is NOT VM-verified; Service Request (TS 23.502 4.2.3.2) and paging on downlink data (TS 23.502 4.2.3.3) NOT implemented — A6 not passed. | 2026-12-29 |
| A7 | Charging Nchf | blocked | - | UPF rejects PFCP Update URR (only Update FAR handled); volume quota cannot be programmed. VM 2026-12-29: SMF release logged vol=95522, time=3600 after ~31 MB traffic (check in A7) | 2026-12-29 |
| A8 | e2e_5g_attach.sh | not started | - | - | - |

## Known gaps
- MME paged a UE that was already reconnecting
- One ping of four lost in an idle wake-up test (cause unknown)
- MME loses sessions on restart
- UPF rejects PFCP Update URR (only Update FAR handled); volume quota cannot be programmed. Blocks A7.
- SMF release logged vol=95522, time=3600 after ~31 MB of traffic (charging/volume accounting gap; check in A7).
- AN release (UEContextReleaseRequest) triggers UEContextReleaseCommand back to the gNB (fixed at 7bd2d96) and the AMF now retains the UE context and SMF sessions for CM-IDLE (77dd27e, unit-tested, not VM-verified) keyed by 5G-GUTI. Remaining gap for step 2: SMF must handle upCnxState DEACTIVATED via PFCP Session Modification with DL FAR=DROP (TS 29.502) and a real AMF+SMF+UPF integration test must show FAR=DROP, IP retained, >300 s, and no IP leak on re-registration.
- Service Request (TS 23.502 4.2.3.2) and paging on downlink data (TS 23.502 4.2.3.3) not implemented.
- AMF does not send UEContextReleaseCommand after a gNB-initiated UEContextReleaseRequest (TS 38.413 8.3). FIXED at 7bd2d96.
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
- nr-gnb CLI trigger: `docker exec ueransim-gnb /ueransim/nr-cli --dump` then `docker exec ueransim-gnb /ueransim/nr-cli <ue-id> --exec "ue-release <ue-id>"` exists in v3.3.0 (used for the A6 AN-release VM check at 7bd2d96). No CLI command exists to force CM-IDLE retention, Service Request, or paging.
- Configs use MCC 001, MNC 01, SST 1, SD 010203, DNN internet, ngapIp 127.0.0.1, gtpIp 172.30.0.1.
- Core defaults to MCC 001, MNC 01 (.env.example). NFs reading PLMN_MNC: s3c-udm, s3c-ausf, amf, s3c-amf. Core uses MNC 010 while UERANSIM uses 01 breaks registration (5G-AKA, GUAMI, TAI, PLMN support).

## AMF_SCP_ADDR
- Default scp5g; service is s3c-scp (profile "scaffold"). AMF code (amf/src/amf_server.py:83-93): USE_SCP defaults False, so AMF connects directly to NRF_ADDR (s3c-nrf:8000). Registration does NOT need AMF_SCP_ADDR unless AMF_USE_SCP=true.

## 5G test totals
- Suite (2026-12-29, after 77dd27e): 854 collected, 11 failed, 835 passed, 8 skipped, 246 subtests passed (141.87s; no hang). Commit 1 adds 3 tests (850->854). Windows host: AF_SCTP unavailable skips test_ng_setup_exchange_over_sctp (test_nodes.py:451) and test_sctp_ppid_uses_kernel_default_send_parameter (test_sls.py:134); dynamic skips: test_crypto.py (3, crypto lib), test_golden_slg.py (1, golden fixture), test_nodes.py SLg listener (1) = 8 skipped. A Linux host (AF_SCTP + optional deps available) collects over 1090 — the residual gap vs 854 is not fully explained by skips alone and may reflect a different branch/test-set state; verify on Linux before relying on the count.
- Failing (Windows, deterministic, after 77dd27e): test_chf.py::OCSCreditControlTests::test_ocs_credit_control_initial_grants_quota and ::test_ocs_credit_limit_reached ("OCS connection error: 0 bytes read on a total of 20 expected bytes" - attributable to the uncommitted ocs/src/ocs_client.py CEA-recursion edit, not staged/committed); test_nodes.py::MME::test_health_states_what_is_missing, ::test_lab_rejects_a_bad_imsi, ::test_location_reporting_is_refused_not_dropped, ::test_scope_lists_gaps; test_pgw_uplane.py::RealUserPlaneTest::test_downlink_reaches_the_enb (timeout, flaky/environment); test_stack_contract.py::TestStaticContracts::test_check_stack_passes, ::test_every_compose_variable_is_documented, ::test_mme_is_slg_only. Full-suite-only flakes that pass alone (not in the deterministic list): test_sgw_orphan_session.py::OrphanSessionTest::test_create_session_timeout_leaves_no_orphan (failed once in the 141.87s run, passes alone in 6.12s) and test_gx_interop.py::PgwPcfGxInteropTests::test_pgw_client_receives_policy_from_pcf_gx (failed in the first full run, passes alone); neither is related to 77dd27e.
- Row check: A0/A1 coded (no VM upgrade); A2/A3 passed on VM at c20e45c/81f0bde (historical, not re-run at 7bd2d96); A4/A5 upgraded on the 2026-12-29 VM run at 32f2ae1; A6 release-command VM-verified at 7bd2d96 and idle retention unit-tested at 77dd27e but not VM-verified; SR/paging not done (not passed); A8 not started. No row upgraded without VM output.