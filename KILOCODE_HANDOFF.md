# KiloCode Handoff: Private Core Linux Lab

Updated: 2026-12-08

## Goal and immediate priority

Continue the Linux container startup test for the custom core. Do not treat
container startup as proof of UE registration, 4G attach, user-plane traffic,
or IPLOOK/Huawei interoperability. Keep the current work focused on making the
default Compose services start and stabilize.

## Repositories and current revisions

- Windows checkout: `C:\Users\KEVIN\Downloads\libraries\5gcore`
- Ubuntu VM checkout: `/opt/net/5gcore`
- Branch: `main`
- Baseline before the heartbeat fix: `7c797a1`
- The VM has pulled `7c797a1`.
- This update adds a PATCH heartbeat call to `corelib/nrf_client.py`, with
  regression coverage in `tests/test_stack_contract.py`.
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

## Validation already done

On Windows, with Python 3.12:

```text
py -3.12 -m unittest discover -s tests -p test_stack_contract.py -v
Ran 33 tests ... OK
```

`scripts/check_stack.py` also passed its contract checks: 34 services, no host
port collisions, with the known `gmlc/src missing` warning. Docker/Compose was
not installed on the Windows workstation, so the new image and STP runtime
configuration have **not** been built or validated locally.

## Latest smoke-test result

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
`registered: 0`; AMF, LMF, and UDR each showed `registered: true` with heartbeat
ages far beyond the 30-second timer. The pasted NRF logs show repeated
heartbeat `PUT`s returning HTTP 422 for earlier NF instance IDs, followed by
successful initial registrations. In the local source, the background loop
registered once and then only waited: it never called the already-implemented
PATCH `heartbeat()` method. That explains why registrations expired and why
local status remained misleadingly stale.

The local fix now invokes `heartbeat()` after each timer wait. A focused
regression test checks that behavior; the stack-contract suite passes 33 tests,
and `scripts/check_stack.py` passes with the known `gmlc/src missing` warning.
This fix is being published in this update; it has not yet been deployed to
the VM.

## Next VM steps

```bash
cd /opt/net/5gcore
git pull --ff-only
git rev-parse --short HEAD
docker compose restart custom-amf custom-lmf custom-udr
sleep 90
docker compose logs --since=3m --no-color custom-nrf custom-amf custom-lmf custom-udr
curl -fsS http://127.0.0.1:8001/health; echo
curl -fsS http://127.0.0.1:8003/health; echo
curl -fsS http://127.0.0.1:8006/health; echo
curl -fsS http://127.0.0.1:8000/health; echo
docker compose ps
curl -fsS http://127.0.0.1:8075/health; echo
```

After this update is available on origin, run the pull/restart commands. Verify
NRF shows three registrations and that each NF's
`last_heartbeat_age_s` stays below the 30-second timer across a 90-second wait.
The NRF access logs should show successful PATCH responses; investigate any
422/404 before declaring the NRF gate passed.

The suite and static stack-contract gate have passed. Keep STP labelled as
process-startup only: M3UA/SS7 peer routing is not configured or verified.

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

The current acceptance gate is container startup/health only. After it passes,
follow the phased checks in `docs/LINUX_LAB_TEST_GUIDE.md`; do not claim
interoperability or production readiness from a healthy `docker compose ps`.
