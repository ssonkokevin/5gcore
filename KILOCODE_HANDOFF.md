# KiloCode Handoff: Private Core Linux Lab

Updated: 2026-12-09

## Goal and immediate priority

The custom core's container-startup and NRF registration/heartbeat gates
passed in earlier VM checks; they have not been re-run with the current local
AMF/AUSF changes. The priority remains custom-AMF registration/attach followed
by UERANSIM validation in the isolated software-only lab.
Do not divert this milestone to Free5GC. UERANSIM simulates radio over software
and requires no SDR or RF transmission.

The current Windows checkout implements NGAP InitialUEMessage and plain 5GMM
Registration Request handling through the custom AUSF 5G-AKA challenge and
RES* confirmation. It is still an incomplete attach: NAS security/Security
Mode, Registration Accept/Complete, N11 PDU sessions, and UPF N3/N6 forwarding
are not implemented. Do not claim or test a complete UE attach yet. Continue
the custom-core path; do not substitute Free5GC.

## Current implementation checkpoint — 2026-12-09

### Implemented locally, not deployed to Linux

- `lib/codecs/nas5g.py` decodes the initial plain Registration Request,
  extracts supported SUCI forms, encodes NAS Authentication Request, and
  parses the Authentication Response.
- `lib/codecs/ngap.py` parses InitialUEMessage and UplinkNASTransport, and
  encodes DownlinkNASTransport. The existing NG Setup APER/SCTP path remains.
- `ausf/src/ausf_server.py` is a custom AUSF registered with the custom NRF.
  It requests authentication vectors from UDM, issues one-time 5G-AKA
  challenges, verifies RES*, and releases KSEAF only after successful
  confirmation. Compose wires its UDM/NRF dependencies and passes the
  configured PLMN into AUSF.
- `amf/src/amf_server.py` discovers AUSF through NRF, requests a challenge on
  InitialUEMessage, returns the NAS Authentication Request over NGAP, checks
  RES* against HXRES*, confirms it with AUSF, then retains SUPI/KSEAF in a
  bounded, expiring in-memory UE context. Stale asynchronous responses cannot
  overwrite a newer context for the same RAN UE ID.
- `corelib/milenage.py` now computes standard HXRES* as
  `LSB128(SHA-256(RAND || XRES*))`, with length validation.
- AMF status/health and the README/lab guide reflect the current milestone.

Focused regression coverage is in `tests/test_nas5g.py`,
`tests/test_ngap_codec.py`, `tests/test_ausf_auth.py`, `tests/test_crypto.py`,
and `tests/test_nodes.py`. AMF tests cover challenge encoding, successful
RES* confirmation, and a mismatch that must not reach AUSF confirmation.
`tests/test_stack_contract.py` checks the Compose service wiring.

### Validation and limitations

- Windows Python 3.12: `py -3.12 -m unittest discover -s tests` passed
  **452 tests, 7 skipped** (about 56 seconds).
- `py_compile` passed for the changed AMF/AUSF, codecs, and tests.
- `scripts/check_stack.py` passed its contracts: 35 services, no host-port
  collisions; it still reports the known `gmlc/src missing` warning.
- CRLF-aware `git diff --check` passed.
- The Windows host does not provide AF_SCTP, so the SCTP test was skipped.
  The handler/codec tests are not evidence of an over-the-wire attach.
- The Linux host previously confirmed kernel SCTP support, but its custom
  services were stopped and these changes have **not** been transferred or
  tested there. No UERANSIM attach has been run.
- pycrate warns that CryptoMobile is unavailable. NAS integrity/ciphering has
  not been implemented; do not accept protected NAS until MAC and replay
  counter validation are implemented and tested.

### Current worktree and Linux preservation notes

- Windows source checkout: `C:\Users\KEVIN\Downloads\libraries\5gcore`.
  The implementation and tests are uncommitted and have not been pushed.
- Linux checkout: `/opt/net/5gcore`, last user-reported HEAD `a30997c`.
  The VM has a dirty `docker/stp/entrypoint.sh` and untracked `artifacts/`.
  Preserve both; do not reset, overwrite, or clean them.
- Linux SCTP was verified with `modprobe sctp` and a Python SCTP socket.
  At the last reported check, the custom Compose services and custom AMF
  were stopped. Do not assume their state has changed.
- The Windows worktree also contains a pre-existing STP entrypoint edit.
  Preserve it; it is unrelated to AMF authentication.

### Next implementation gates

1. Implement and test KAMF/K_NAS derivation and NIA2/NEA2 using verified
   vectors; add proper UE security-capability negotiation.
2. Send Security Mode Command and validate Security Mode Complete with NAS
   integrity checks, correct COUNT/direction handling, replay protection, and
   correct new-context security-header behavior. Keep failures closed.
3. Implement protected Registration Accept and verify Registration Complete;
   update the bounded AMF context/state tests.
4. Implement UE-triggered N11 PDU-session setup through custom SMF/UPF, then
   GTP-U/N3 and N6 forwarding. Test registration separately from user-plane
   traffic.
5. Only after those gates, transfer/rebuild the custom code on the Linux VM
   while preserving its STP edit and `artifacts/`, then test N2 with UERANSIM.

Do not run the reference-core Compose profile as a substitute. Keep the
registration/security and PDU-session/user-plane milestones distinct.

## Reference-core preparation checkpoint (historical)

- The selected approach is to run the reference stack and UERANSIM sequentially
  on the existing Ubuntu VM, not alongside the custom stack.
- The official Free5GC Compose repository is cloned separately at
  `/opt/net/free5gc-compose`, commit `3d203f7`. Its Compose configuration
  validated and the v4.3.0 Free5GC/UERANSIM images were pulled.
- The Free5GC WebUI host ports 5000, 2122, and 2121 were verified as bound to
  `127.0.0.1`. The configured `10.100.200.0/24` network does not overlap the
  VM routes that were checked. `/dev/net/tun` exists.
- VM resources after pulling: 9.7 GiB RAM total, 7.7 GiB available, 8 CPUs,
  and 19 GiB disk available.
- The running VM kernel is `6.8.0-151-generic`; matching headers are installed.
  `gtp5g` v0.9.5 is not installed or loaded. Its build has not yet been
  attempted; kernel compatibility is not yet verified.
- The reference stack has **not** been started, the custom stack has **not**
  been stopped, and no UE registration or PDU-session test has run.
- Do not run this repository's `docker compose --profile free5gc up -d`.
  That profile is reference-only and is not the prepared official test setup.

This preparation is not the active test path. Do not start the reference stack
or switch away from the custom core for this milestone. Keep real SIM
credentials out of simulator configs; use synthetic subscriber data only.

## Historical repository and VM checkpoint

- Windows checkout: `C:\Users\KEVIN\Downloads\libraries\5gcore`
- Ubuntu VM checkout: `/opt/net/5gcore`
- Branch: `main`
- Latest pushed commit: `9ac0b12` (`Record NRF heartbeat verification`)
- The VM has pulled `ee4e584` and the NRF registration/heartbeat check passes.
- The VM has not yet pulled the documentation-only commit `9ac0b12`.
- The fix calls PATCH heartbeats from `corelib/nrf_client.py`, with regression
  coverage in `tests/test_stack_contract.py`.
- Latest VM `docker compose ps --all` shows the default services running;
  healthchecks shown are healthy. STP was `running` with restart count 0 both
  before and after a 30-second wait.

The Windows worktree had a pre-existing user edit in
`docs/LINUX_LAB_TEST_GUIDE.md`. It was deliberately left untouched and not
included in commits. Preserve that edit.

## What failed on the VM and what changed

After pulling `d0bae55`, the VM successfully rebuilt HSS, UDM, and PCF, but
bootstrap timed out:

- `core-custom-udm` exited because `udm/src/nhss_client.py` imports `httpx`,
  which was missing from the UDM image. Commit `c4a1a52` adds pinned
  `httpx==0.27.2` to `docker/udm/Dockerfile`.
- `core-osmo-stp` exited because the installed Osmocom STP parser rejected
  `network-indicator natl` as an unsupported command. Commit `c4a1a52` removes
  that directive and its unused `STP_NI` wiring from the Compose defaults,
  example environment, template, and entrypoint.

The VM log showed both containers exiting with code 1. After pulling
`c4a1a52`, UDM builds and reports healthy. The latest STP logs now show the
config rendered and the telnet interface available, with no parser error.
The VM now confirms STP remains running without restarts. The default service
startup gate is therefore stable, subject to the HTTP smoke checks and software
regression tests below.

The local Windows worktree also has uncommitted KiloCode edits to the STP
entrypoint/template beyond `c4a1a52`. They remove ASP/AS, M3UA routes, and
additional directives to get minimal startup. Preserve them; they are not
evidence of M3UA functionality and are not part of the pushed commit.

HSS and PCF were healthy. `core-camel` and `core-ocs` exited 0; they are
scaffold-profile services and are not expected in the default stack. The
`gmlc/src missing` message is a known warning, not the reported startup issue.

## Historical validation before AMF/AUSF integration

On Windows, with Python 3.12:

```text
py -3.12 -m unittest discover -s tests -p test_stack_contract.py -v
Ran 33 tests ... OK
```

`scripts/check_stack.py` also passed its contract checks: 34 services, no host
port collisions, with the known `gmlc/src missing` warning. Docker/Compose was
not installed on the Windows workstation, so the new image and STP runtime
configuration have **not** been built or validated locally.

## Historical Linux smoke-test result before AMF/AUSF integration

The VM initially showed AMF and LMF as `degraded` because NRF rejected their
registration with HTTP 422. Their shared `NrfClient` serialized
`nfInstanceID`; the NRF expects the case-sensitive field `nfInstanceId`. UDR
uses the same client.

Commit `7c797a1` changes the shared client field to `nfInstanceId` and adds a
regression test. On the VM, after pulling the fix and recreating `custom-amf`,
`custom-lmf`, and `custom-udr`, all three initially reported `registered:
true`; NRF reported `registered: 3`.

The first full VM suite ran 414 tests in about 87 seconds: 2 setup errors and 1
skipped. Both errors were port conflicts because the live containers occupied
the ports the in-process tests need:

- `test_nodes.AMF`: address `38412` already in use (`core-custom-amf`).
- `test_nodes.MME`: address `3875` already in use (`core-custom-mme`).

These are test-environment conflicts, not failing assertions. The subsequent
`scripts/check_stack.py` passed with the known `gmlc/src missing` warning.
Some `ERROR:wire` logs are expected from resilience tests that deliberately
exercise handler exceptions; those tests report `ok`.

After temporarily stopping `custom-amf` and `custom-mme`, the full suite passed:
431 tests in about 88 seconds, 1 skipped. `scripts/check_stack.py` passed with
the same known GMLC warning. Both services were started afterward; the last
`docker compose ps` was captured immediately and showed their health as
`starting`. A later check after 20 seconds showed AMF and MME healthy.

The later VM check showed all containers healthy, but NRF reported
`registered: 0`; AMF, LMF, and UDR showed stale local `registered: true`
values. Source inspection found that the client loop registered once and then
only waited; it never called the existing PATCH `heartbeat()` method.
Commit `ee4e584` fixes the loop and adds a regression test.

After pulling `ee4e584`, the VM restarted AMF, LMF, and UDR and waited 90
seconds. NRF logs show successful initial `PUT` registrations (`201 Created`)
and two rounds of heartbeat `PATCH` responses (`200 OK`) for all three NFs.
The final health checks reported AMF, LMF, and UDR `status: ok`,
`registered: true`, and heartbeat ages of 28.9-29.9 seconds; NRF reported
`registered: 3`, using Redis, with a 30-second heartbeat timer. The expired
instance `DELETE` requests returning 404 during restart are harmless cleanup:
those old NRF records had already expired.

At that checkpoint, **the NRF registration/heartbeat gate had passed.** The
LMF still reported `provider: none` because `LMF_PROVIDER_URL` was empty, so
location requests returned 501. That check predates the current AMF/AUSF
changes and did not demonstrate UE attach, user-plane traffic, or vendor
interoperability.

## Next steps

Follow the five current implementation gates above. The first gate is NAS key
derivation and security algorithms; AMF/AUSF challenge and confirmation are
already implemented locally, so do not repeat that work. Preserve the Linux
STP edit and artifacts when the code is eventually transferred.

Do not repeat the NRF restart check unless the stack changes or registrations
become stale. Keep STP labelled as process-startup only: M3UA/SS7 peer routing
is not configured or verified.

The pasted command sequence had an accidental `--allcd` concatenation, which
produced `unknown flag`; a subsequent `docker compose ps --all` produced the
usable status output. Run each command on a separate line.

Do not share `.env` or credentials. Preserve database volumes; do not use
`docker compose down -v`, prune, or delete volumes. The existing published
host ports should remain bound to `127.0.0.1`.

## Architecture expectations and limits

The material in `D:\core dpi` (including IPLOOK/Huawei architecture,
configuration, and vendor package references) informs future design; the
current Compose stack does not integrate those vendor binaries or implement
complete Huawei/IPLOOK product nodes.

The user ultimately expects USN-like subscriber capabilities and UGW-like
gateway capabilities. These are not complete in the current build:

- HSS/UDM/UDR are partial subscriber-data functions, not a finished converged
  USN-equivalent node.
- The custom UPF has PFCP control functionality, but no GTP-U/N3/N6 packet
  forwarding.
- Complete SGW/PGW/SGSN/GGSN functions are absent; 4G/5G attach and end-to-end
  user-plane procedures are not established.
- GMLC remains separate, and the repository currently warns that `gmlc/src`
  is missing.

Container startup and NRF registration passed in earlier VM checks only; the
current local AMF/AUSF changes are not deployed there. Follow the phased checks
in `docs/LINUX_LAB_TEST_GUIDE.md`; do not claim UE attach, user-plane
forwarding, interoperability, or production readiness from those earlier
results.
