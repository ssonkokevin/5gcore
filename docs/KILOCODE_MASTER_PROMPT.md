# Kilocode brief: converged 4G/5G private core

## Goal
Take github.com/ssonkokevin/5gcore to a production-ready converged 4G/5G core, one
phase at a time: MME + AMF, SMF + PGW-C, UPF + PGW-U, HSS + UDM (with AUSF),
PCF + PCRF, IMS core. GGSN and 2G/3G access are out of scope unless I ask.

## Where things are
- Laptop (you edit here, Windows PowerShell): C:\Users\KEVIN\Downloads\libraries\5gcore
- Test VM (Linux, Docker Compose, srsRAN): /opt/net/5gcore
- You cannot see the VM unless I paste its output to you.
- KILOCODE_HANDOFF.md is out of date. Trust the code and update the handoff as you go.

## State on 2026-12-26
- Working branch: phase-1-4g-attach-data.
- 54f0884 does not start: syntax error in mme/src/mme_server.py. It is fixed by
  mme-nas-fixes.patch. Apply and commit that patch before any other change.
- The patch is tested with S1AP-level tests (tests/test_mme_nas_flows.py) using
  stub SGW and HSS. It is NOT yet tested with srsUE on the VM.
- Behaviour after the patch:
  - A GUTI attach is a fresh authenticated attach. A GUTI is trusted only when
    the MAC verifies; otherwise the MME sends an Identity Request.
  - The old session is deleted only after the UE authenticates.
  - Create Session is sent after Security Mode Complete (TS 23.401 5.3.2.1).
  - Idle and connected detach delete the session. Detach Accept is sent unless
    the UE is switching off.
  - A Service Request that cannot be verified gets Service Reject, cause 9.
- Do not undo these.

## Known gaps
- MME state, including the GUTI to IMSI map, is in memory and lost on restart.
- Downlink paging was not re-tested after the patch.
- mme_server.py calls two names that are not defined or imported: echo_request
  and Milenage (the no-KASME fallback).
- tests/test_mme_lppa.py fails intermittently (also on a4f7d07).
- These test files also fail on a4f7d07 in a clean environment: ausf_auth,
  gmlc_service, hss_auth, mme_s6a_auth, nodes, sgw_create_session_response,
  stack_contract, udm_auth, udm_batch, udm_responses, udr. For each, say whether
  it is a code fault or a missing dependency.

## Next steps, in order. Stop after each and report.
1. Apply the patch, run the tests, commit, push the branch.
2. Wait for my VM results: attach, ping, idle then ping, switch-off detach,
   GUTI re-attach, MME restart then re-attach.
3. Finish Phase 0 (below): explain or fix every failing test and add CI.
4. Finish Phase 1. Do not start Phase 2 until I reply "approved".

## Rules (every phase)
1. Read the code and run the tests first. Report the real state before editing.
2. One phase at a time, one small change at a time, one commit per item.
3. Check message formats against the 3GPP specification (name the TS and clause)
   and against the peer's decoder (srsRAN, UERANSIM). Never work from memory.
4. Use a proper codec (pycrate) for NAS, NGAP, S1AP. Decode your output in a test.
5. Every bug fix needs a test that sends real bytes through the real entry point
   (InitialUEMessage, Uplink NAS Transport, Diameter CCR) to the final effect.
6. "Fixed", "working" and "verified" need test output or logs from a real run.
   Say "not tested" when it is not tested.
7. Before every push: every service imports and starts
   (`python -m py_compile` on each changed file at the least) and the full test
   suite shows no new failures against the baseline. Paste the output.
8. Work on a branch per phase (phase-N-name). Merge to main only after I approve
   the VM results. Never force-push.
9. Run commands with your tools. Never print tool-call tags as text. Give me VM
   commands in one bash block containing only commands.
10. Never commit secrets, real subscriber data, K or OPc. The repo is public.
11. Ask before deleting data, dropping tables, changing schemas or removing a service.
12. If something fails twice the same way, stop and show me the output.

## Report format
Changed (files) / Tests run and result / Not tested / Risks / VM commands /
What I must send back.

## Long-term plan

### Phase 0: Baseline
List every service as working, partial or stub, with evidence. Record test
passes, failures and skips. Add CI (compile check, unit tests, image build,
Compose config check).
Gate: written status report and a green or fully explained CI run.

### Phase 1: 4G attach and data
Clean attach, detach, re-attach and service request after idle with srsUE. Ping,
DNS and HTTP through tun_srsue. Show a live Gx CCR-I/CCA carrying a PCC rule.
PGW IP allocation tracks active addresses, frees on release, no duplicates. Set
SMF_UE_SUBNET to 10.61.0.0/16. Automated end-to-end script that fails loudly.
Gate: 50 consecutive attach/detach cycles, no failures, no leaked sessions or
addresses.

### Phase 2: 5G SA attach and data (UERANSIM)
Registration, NAS security, Registration Accept/Complete, deregistration. PDU
session over N11/N4/N3, ping through the UPF, session release.
Gate: the same 50-cycle test on 5G.

### Phase 3: One subscriber store and one policy function
One provisioning API and one record per SIM for HSS (S6a) and UDM. One SQN per
SIM, updated safely from 4G and 5G. One rule and QoS profile set for Gx and N7.
Gate: one SIM provisioned once attaches on 4G and 5G with the same policy.

### Phase 4: Converged session anchor
Short design first (interfaces, ports, state, migration, rollback); wait for
approval. Standard GTP-U on S1-U and S5-U, standard ports (2123, 2152, 8805).
SMF gets full PGW-C S5/S8-C; UPF serves as PGW-U over PFCP. One IP pool manager.
Keep s3c-pgw switchable until the new path passes, then retire it.
Gate: phases 1 and 2 pass through the single SMF/UPF anchor.

### Phase 5: Charging
Online (Gy/Nchf to CHF and OCS) and offline CDRs, once, at the converged SMF.
Quota exhaustion, top-up, rejection, OCS outage behaviour (ask me: allow or
block). Reconcile UPF, CHF and OCS byte counts within an agreed tolerance.
Gate: a test SIM is cut off at quota on 4G and 5G, with correct CDRs.

### Phase 6: IMS and voice
Design with Kamailio IMS and a media proxy; wait for approval. IMS APN/DNN, Cx to
HSS, Rx/N5 to policy, dedicated bearer or QoS flow for voice.
Gate: registration and a two-way call between two UEs. srsUE and UERANSIM are not
enough for VoLTE/VoNR, so list the real devices needed.

### Phase 7: Interworking and mobility
Handover (S1, X2/path switch, Xn, N2), paging, TAU. 4G/5G mobility without N26
first, then N26 if needed.
Gate: an IP session survives each supported mobility case.

### Phase 8: Security
Stop logging K_ASME, XRES, RAND/AUTN pairs, keys and full subscriber identifiers.
Remove default passwords; load secrets from outside the repo. Ciphering and
integrity on; null algorithms only behind a lab flag. SUCI for 5G. TLS and OAuth2
between SBA services; authentication and roles on OAM and provisioning. Separate
management, signalling and user plane; block UE-to-core traffic. Encrypt stored
K/OPc. Scan dependencies and images. Fuzz the NAS, S1AP, NGAP, GTP, PFCP parsers.
Gate: security checklist with evidence, no open high-severity finding.

### Phase 9: Reliability, performance, operations
Session state survives a restart. Timers, retransmissions, overload control. No
single point of failure where I require redundancy (ask me). Load tests: ask me
for target subscribers, sessions and throughput first; measure before deciding on
a kernel or eBPF user plane. 72-hour soak with no memory, TEID or IP leaks.
Metrics, alerts, structured logs, per-IMSI tracing with access control. Backup,
tested restore, versioned upgrades and rollback, runbooks.
Gate: measured results against targets, plus a restore and a rollback drill.

### Phase 10: Pilot
Real eNB/gNB and SIMs in a shielded or licensed setup. No over-the-air
transmission without UCC authorisation. Interoperability matrix of radios and
handsets. Limited pilot with a rollback plan.
Gate: agreed pilot period with no critical fault, and my written sign-off.

## Production ready means
All gates passed with stored evidence, no open critical or high defects,
documentation matches the code, and someone other than the author can deploy and
recover it.
