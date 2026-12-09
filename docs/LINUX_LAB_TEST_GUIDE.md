# Linux lab test guide

Status: preparation guide, 2026-12-01. This is not a declaration that the core
is ready for end-to-end network testing. It separates tests that run today
from the signaling and traffic gates that still need implementation.

## 1. Target scope and current status

The target is a custom, staged 2G/3G/4G/5G core testbed. Converged means shared
subscriber and operations models, plus a reusable IP forwarding engine where
practical; it does not mean that each generation uses the same control-plane
protocol or that all nodes are already implemented.

Huawei 4G/3G material is a vendor architecture reference for component roles
and deployment topology; protocol behavior and interoperability requirements
remain grounded in the applicable 3GPP specifications. The planned convergence
keeps AMF, MME, and SGSN control procedures distinct while sharing subscriber
and operations models, and reuses packet-forwarding components only where
their bearer and tunnel semantics are compatible.

| Node or function | In the target? | Current repository status |
|---|---|---|
| 5G AMF | Yes | Custom SBI/location proxy and NG Setup APER/SCTP listener exist. InitialUEMessage triggers a UDM-backed AUSF 5G-AKA challenge; the AMF checks RES* and retains KSEAF after AUSF confirmation. NAS integrity/ciphering, Security Mode, Registration Accept/Complete, PDU sessions, user-plane forwarding, and independent-gNB/UERANSIM verification remain outstanding. |
| 4G MME | Yes | SLg/LCS functions and an S1AP/LPPa lab association path exist. The lab path can read a plain EPS Attach Request; it is not a complete S1AP/NAS attach, and S11/S6a are not complete. |
| 2G/3G SGSN | Yes, as a later interworking phase | Not implemented as a network function. |
| 5G UPF | Yes | Custom PFCP association and in-memory session/PDR/FAR/QER control are implemented and covered with the SMF client in local integration tests. Session state is volatile; GTP-U/N3 and N6 packet forwarding are not implemented. |
| 4G PGW / SGW | Yes, as later EPC work | SGW and PGW user-plane functions are not implemented. The SMF has partial PFCP and GTPv2-C code; this does not provide a working EPC. |
| 2G/3G GGSN | Yes, after SGSN work | Not implemented. |
| Shared UPF/PGW/GGSN forwarding engine | Architectural target | Not implemented. Keep PFCP, GTPv2-C, and GTPv1-C control adapters technology-specific; sharing a packet-forwarding engine does not make the control procedures interchangeable. |

Therefore, the Linux steps below can validate the current containers' startup
and health, exercise the custom SMF/UPF PFCP control exchange in local tests,
and run codec and simulator tests. They cannot yet demonstrate
5G registration, 4G attach, SGSN attach, a live end-to-end Diameter/MAP
interconnect, or user-plane traffic through the custom UPF/PGW/GGSN.

## 2. Lab safety and prerequisites

Use a dedicated Linux VM/server and an isolated lab network. Do not connect
this testbed to a public mobile network, production operator signaling, or
subscriber data. Use only test identities and private lab PLMN values. Compose
published ports bind to `127.0.0.1` by default. Set `LAB_BIND_IP` to the
confirmed isolated lab NIC address only when that NIC exists; never use
`0.0.0.0` or expose the compose stack to the public Internet.

Required:

- Linux x86-64 host with Docker Engine and Docker Compose v2.
- Python 3.12 for the repository test suite.
- At least 3 GB currently available RAM and 10 GB free disk; more is needed
  when building images.
- A non-overlapping route for the configurable compose network `CORE_SUBNET`
  (default `172.30.0.0/16`).
- SCTP kernel support for the custom AMF N2 listener and SIGTRAN/STP checks.
  Load it with `sudo modprobe sctp` if available. The custom MME S1 path is
  still a lab TCP carrier, not a production SCTP S1 interface.
- `curl`, `git`, and the usual compiler/build dependencies required by Docker
  image builds.

The host preflight also reports GTP kernel-module and huge-page status. Those
are informational for the current control-plane-only UPF; they do not enable
a user plane.

## 3. Get the code and prepare the host

Run these commands on the Linux lab host after this guide and the intended code
changes have been committed and pushed to the repository:

```bash
git clone https://github.com/ssonkokevin/5gcore.git
cd 5gcore
git switch main
git pull --ff-only
git rev-parse --short HEAD
git status --short --branch
```

Record the commit hash with every test run. Keep the worktree clean so test
results are attributable to a known revision.

Prepare local environment and inspect the supplied defaults:

```bash
cp .env.example .env
chmod 600 .env
grep -n 'change-me' .env
```

Edit `.env` and replace all `change-me` passwords with unique lab-only values.
Do not copy production credentials or commit `.env`. Leave the sample PLMN
and point codes in their private lab ranges unless a reviewed lab plan requires
different values. Resolve host-port conflicts by changing the documented
`*_HOST_PORT` settings in `.env`, not the compose file.

```bash
sudo modprobe sctp
./scripts/preflight.sh --strict
# Optional parser regression check (uses a synthetic socket; does not bind a port):
bash scripts/preflight.sh --self-test-port-conflict
docker compose config --quiet
```

Resolve every preflight failure before starting the stack. A preflight pass
checks host prerequisites and port availability; it does not check protocol
conformance or packet forwarding.

## 4. Run software tests

The unit and simulator tests can run without Docker:

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements-dev.txt \
  pyyaml fastapi httpx cryptography pycryptodome pydantic \
  python-multipart uvicorn requests==2.32.3
python -m unittest discover -s tests -v
python scripts/check_stack.py
```

Useful focused suites:

```bash
python -m unittest tests.test_s1ap_codec tests.test_s1_link tests.test_lab_enb -v
python -m unittest tests.test_ngap_codec -v
python -m unittest tests.test_lcsap_codec tests.test_lpp_codec \
  tests.test_lppa_codec tests.test_sls -v
python -m unittest tests.test_mme_location tests.test_mme_failure_modes \
  tests.test_mme_lppa tests.test_mme_lcsap -v
python -m unittest tests.test_diameter_codec tests.test_diameter_framing \
  tests.test_golden_slg tests.test_pfcp_codec tests.test_upf_pfcp_server -v
```

These are codec, in-process, or simulator tests. The NGAP suite includes an
SCTP round trip when the host supports AF_SCTP; on hosts without it, that case
is skipped. Neither result proves interoperability with an independent gNB.
A passing result is not proof
that a remote 3GPP peer, real SCTP association, radio, or packet datapath works.
In particular, the S1 lab path uses the repository's lab transport abstraction;
do not label it an over-the-wire SCTP attach.

## 5. Start and inspect the current container stack

Only proceed on the isolated lab host after `.env` and preflight are reviewed:

```bash
./scripts/bootstrap.sh
docker compose ps
docker compose logs --tail=200 custom-amf custom-mme custom-smf custom-upf
```

Check the exposed HTTP health endpoints using the configured host ports:

```bash
curl -fsS "http://127.0.0.1:${NRF_HOST_PORT:-8000}/health"
curl -fsS "http://127.0.0.1:${CUSTOM_UDM_HOST_PORT:-8007}/health"
curl -fsS "http://127.0.0.1:${AMF_HOST_PORT:-8001}/health"
curl -fsS "http://127.0.0.1:${LMF_HOST_PORT:-8003}/health"
curl -fsS "http://127.0.0.1:${MME_HTTP_HOST_PORT:-8075}/health"
curl -fsS "http://127.0.0.1:${SMF_HOST_PORT:-8002}/health"
```

The AMF `/n2/status` endpoint reports whether its SCTP listener started,
which PPID it uses, and counts decoded InitialUEMessage Registration Requests.
On a host without SCTP support, the AMF keeps its HTTP API up and reports the
listener as unavailable. The AMF does not yet authenticate or answer those
requests, so this is not UE registration or attach. UPF logs distinguish the
PFCP control-plane listener from the GTP-U listener, which explicitly discards
packets. PFCP sessions exist only in memory and are lost on process restart. A
healthy container or HTTP endpoint only proves that the process started.

For a bounded lab capture, create a protected output directory and capture only
traffic generated by your test run:

```bash
mkdir -p artifacts
sudo tcpdump -i any -s 0 -w artifacts/lab-run.pcap \
  'udp port 8805 or udp port 2152 or tcp port 3875 or sctp'
```

Stop `tcpdump` with Ctrl-C after the test. PCAPs can contain subscriber
identifiers and signaling data; protect them and do not commit them. The
current unit tests do not automatically generate this capture.

When finished, stop containers without deleting their persisted database
volumes:

```bash
docker compose down
```

Do not add `-v` unless you intentionally want to erase lab database state.

## 6. Signaling and traffic test matrix

| Flow | What can be exercised now | What is still required for an end-to-end pass |
|---|---|---|
| Container startup and SBI health | Compose services and health endpoints | Clean Linux deployment must be recorded; container health is not attach. |
| 5G NRF / AMF / LMF location service calls | SBI and configured-provider/error behavior in unit tests | NGAP, NAS, AUSF-mediated 5G-AKA, security mode, UE registration, and real measurement provider. |
| 5G NG Setup and UE registration | NG Setup handler is wired to SCTP; codec tests cover InitialUEMessage and plain Registration Request decoding. The AMF retains a pending in-memory context but sends no NAS response. | Verify InitialUEMessage ingress with UERANSIM on the isolated Linux lab host, then implement AUSF-mediated authentication, NAS security, and Registration Accept before calling registration successful. |

| PFCP control plane | In-process SMF/UPF test covers association, session create, allocated F-TEID, FAR modification, deletion, malformed-rule rejection, and retransmission idempotency. | Linux UDP interoperability with an independent PFCP peer is not tested; session state is in-memory and not persistent. |
| 5G PDU session and N3/N6 traffic | No complete UE-triggered PDU session; PFCP control behavior is tested independently of AMF attach. | Custom AMF NGAP/NAS attach, N3 GTP-U decapsulation/encapsulation, N6 routing, and ping/throughput tests. The current GTP-U listener discards datagrams. |
| 4G MME S1/LPPa lab behavior | S1AP/LPPa codecs, lab association, paging/relay, and failure-mode simulator tests | Conformant SCTP S1AP and complete NAS attach, S6a to HSS, S11 to SGW, and bearer/user-plane procedures. |
| 4G GMLC/SLg location | MME location procedures and golden/codec tests in the lab harness | Real GMLC Diameter peer exchange, supported MME subscriber/location procedures, and an operator- or lab-approved source. Synthetic cell-plan results must remain labelled as synthetic. |
| 2G/3G SGSN / GGSN | Existing data/authentication and MAP/Diameter unit tests only | SGSN, Gb/Iu-PS, Gn/Gp, GGSN, conformant MAP/SCCP/SIGTRAN procedures, and test RAN/peer. These nodes are absent. |
| MAP, S6a, Cx, STP/DRA | Codec and selected local answering tests | Protocol-conformance tests with independent peers. The current MAP responder is lab-only/non-conformant, and the DRA is not a live Diameter relay. |

Do not mark a flow as passed unless the relevant independent peer completed
the procedure, the result was correlated to the request, negative cases were
tested, and a protected packet trace or deterministic test artifact was saved.
For traffic, record UE address, DNN/APN, tunnel endpoints, packet counters,
ping result, and session deletion/cleanup. Do not report throughput until
forwarding is implemented and measured.

## 7. Recommended Linux test sequence and exit gates

1. **Host and build gate:** strict preflight passes; compose parses; all
   expected services start and their health checks stabilize.
2. **Software regression gate:** full unit suite and stack contract checks
   pass on the same recorded commit.
3. **Current signaling harness gate:** S1AP/LPPa/MME simulator and Diameter/
   PFCP codec and in-process control-plane suites pass; failures and synthetic
   data are labelled accurately.
4. **Custom 5G attach gate (future):** independent gNB/UE simulator completes
   NG Setup, Registration, AUSF/UDM authentication, and NAS security through
   the custom AMF. Initial message decoding alone is not an attach pass.
5. **Custom 5G traffic gate (future):** PDU session installs PFCP state,
   allocates UE IP, carries N3/N6 packets, passes ping/DNS, updates counters,
   and removes state on release.
6. **4G gate (future):** LTE simulator completes MME attach, S6a and S11
   procedures, obtains a bearer/IP address, and passes user-plane traffic.
7. **2G/3G gate (future):** only after SGSN/GGSN and selected radio/core peers
   are implemented; validate Gb or Iu-PS and Gn/Gp separately.
8. **Convergence gate (future):** demonstrate independent 5GC, EPC, and
   2G/3G control procedures using the intended shared subscriber model and
   forwarding engine, without cross-technology session-state assumptions.

Each gate should have its own reproducible test command, peer/simulator
versions, expected protocol messages, success and failure cases, and saved
evidence before the next gate is called ready.
