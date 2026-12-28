# Action plan: 5G SA, then Gy/OCS, then 4G/5G interworking

Date: 2026-12-28. Start point: `main` at 4bd83f9.

## How to read this
- This plan sets the ORDER of work. KILOCODE_MASTER_PROMPT.md gives the detail and
  rules. Where they disagree, this plan wins.
- The master prompt is partly out of date: 4G attach, idle, paging, detach and a
  50-cycle soak now pass on the VM (docs/4G_TEST_REPORT.md). Gy CCR-I is now sent
  and carries a Session-Id (docs/GY_OCS_AUDIT.md lists what is still wrong).
- The 4G quota cut-off in master GATE 1 moves to Stage B.
- Ignore the "Phase 2" numbering in other files under docs/.

## Rules
1. One item at a time, one commit per item. Report, and stop at each GATE until I
   reply "approved".
2. Read the code and run the tests before changing anything.
3. Check message formats against the 3GPP spec (cite TS and clause) and the
   peer's decoder. Do not invent formats.
4. "Done" or "working" needs a test result or a VM log. Otherwise say "not tested".
5. Tests use the real client against the real server. Do not weaken, skip or
   delete tests.
6. Branch per stage. Merge to main only after I approve VM results. No force-push.
7. The repo is public: no K, OPc, real subscriber data, logs or pcaps.
8. Ask before deleting data, changing schemas or removing a service.
9. VM commands go in one bash block, commands only. If something fails twice,
   stop and show me the output.

## Status tracking (mandatory)
Keep `docs/STATUS.md` with one row per item below:

| ID | Item | Status | Commit | Evidence | Date |

Status is one of: not started, coded, passed locally, passed on VM, failed, blocked.
- Update it after EVERY test run, local or VM, including failures, then commit
  and push it.
- "passed on VM" only after I paste the VM output. Name the tested commit.
- Keep a "Known gaps" list under the table. Start it with: MME paged a UE that
  was already reconnecting; one ping of four lost in an idle wake-up test (cause
  unknown); MME loses sessions on restart.
- End every report with the rows that changed and the next item.

## Stage A: 5G SA attach, data and charging (branch phase-2-5g)
Charging here means SMF to CHF over Nchf. CHF has OCS and CGRateS disabled by
default; leave them disabled until Stage B.

- A0 Baseline, no code changes. Which s3c-* 5G services build and start, test
  results, and how UERANSIM is run on the VM. I found no UERANSIM service or
  config in the repo: add the setup to the repo, with keys read from .env.
- A1 Set SMF_UE_SUBNET=10.61.0.0/16 everywhere, including .env.example. Check the
  VM .env.
- A2 Registration, 5G-AKA, NAS security, Registration Complete.
- A3 PDU session over N11, N4 and N3. Ping, DNS and HTTP through the UE tunnel.
- A4 Policy from PCF (N7) applied to the session.
- A5 PDU session release and UE deregistration. No leaked sessions, IPs, TEIDs
  or charging sessions.
- A6 Idle, service request and paging.
- A7 Charging: Nchf create, update and release, with usage that matches the UPF
  byte count within a tolerance you propose. CDR written. A test SIM is cut off
  at quota. CHF outage behaviour: report what happens now (the SMF appears to
  let the session through) and ask me whether to allow or block.
- A8 scripts/e2e_5g_attach.sh covering A2 to A7, failing loudly, with leak checks.

GATE A: 50 consecutive cycles on the VM, zero failures, zero leaks, quota cut-off
shown. The 4G 50-cycle soak still passes.

## Stage B: Gy/OCS online charging (branch phase-3-gy)
Work from docs/GY_OCS_AUDIT.md and master item 1.4. Re-check each fault first.

- B1 AVP codes, grouped AVP decoding, Unsigned64 octet counts (RFC 4006).
- B2 CER/CEA with the correct command code, application ID 4, no Result-Code in
  requests, watchdog and reconnect.
- B3 OCS: per-IMSI balance, reservation, deduction, rejection,
  Final-Unit-Indication. No hardcoded grants. Run it as a normal Compose service.
- B4 PGW: count bytes, CCR-U at threshold and on validity expiry, CCR-T with used
  units, cut-off and recovery after top-up.
- B5 Configurable OCS outage behaviour. Ask me for the default.
- B6 CHF uses the same OCS and balance when ocs_enabled is true.
- B7 tests/test_gy_interop.py: grant, update, exhaustion, terminate.
- B8 Offline CDRs written to persistent storage.

GATE B: on the VM, a test SIM is cut off at quota on 4G and on 5G and recovers
after top-up; byte counts and CDRs agree. 4G and 5G 50-cycle tests still pass.

## Stage C: 4G/5G interworking and convergence (branch phase-4-interworking)
- C0 Write docs/CONVERGENCE_DESIGN.md first (current and target diagram,
  interfaces, ports, data model, IP pools, migration order, rollback).
  GATE C0: I approve the design before any code.
- C1 One subscriber record and one SQN per SIM; one provisioning API for HSS/UDM.
- C2 One policy rule set for Gx and N7.
- C3 One balance and CDR format for 4G and 5G.
- C4 Standard GTP-U on S1-U and S5-U (port 2152); UPF serves as PGW-U over PFCP.
- C5 SMF provides PGW-C on S5/S8-C, with one IP pool manager.
- C6 4G uses SMF/UPF behind a config flag. Retire s3c-pgw only after it passes.
- C7 Mobility between 4G and 5G without N26, keeping the IP address. Propose N26
  after that. State first what srsUE and UERANSIM cannot test, and which real
  devices are needed.

Rerun the 4G and 5G tests after each of C1 to C6.
GATE C: one SIM, provisioned once, attaches on 4G and 5G through the same SMF/UPF
with the same policy and balance; 50 cycles each, zero leaks.

## Not in this plan
IMS, GGSN, 2G/3G, and production readiness (master Milestone 4) until I say so.

## Start now
Create docs/STATUS.md, then do A0 only. Report and stop.
