# UE and bladeRF SDR lab

## Current readiness

The custom core is not yet UE-attach ready. Its custom AMF does not terminate
NGAP/N2 or NAS, its custom MME does not implement attach, and its custom UPF is
not a forwarding datapath. The `free5gc` Compose profile is therefore the
initial attach target for a bladeRF/srsRAN lab. The custom functions remain
available for incremental replacement and protocol testing.

## Reference topology

```text
UE + bladeRFx40
        |
  srsRAN gNB/eNB host
        |  N2: SCTP 38413 (mapped to container 38412)
        |  N3: UDP 18152 (mapped to container 2152)
        v
  free5GC reference profile
    AMF / AUSF / UDM / NRF
    SMF / UPF / PCF / CHF
```

The gNB/eNB must use the Linux host IP that publishes the mapped ports. Docker
service names such as `amf` and `upf` are valid only inside the Compose network
and must not be placed in an external RAN configuration.

## Start the reference core

On a Linux host with Docker Compose v2:

```bash
cp .env.example .env
# Set PLMN_MCC, PLMN_MNC, and the subscriber/session values used by the RAN.
./scripts/sdr-preflight.sh
./scripts/bootstrap.sh --reference --no-build
docker compose --profile free5gc ps
```

The reference images are pulled from the configured Free5GC version. The
bootstrap script starts only the profiled reference services; it does not start
the custom core beside them.

## RAN configuration requirements

Use the same values in the UE, gNB/eNB, and core:

- MCC/MNC: `.env` values, defaulting to the lab PLMN.
- TAC: `1` unless changed consistently in the core and RAN.
- AMF address: the core host IP, port `${F5G_AMF_N2_HOST_PORT:-38413}`.
- GTP-U address: the core host IP, port `${F5G_UPF_GTPU_HOST_PORT:-18152}`.
- Slice/DNN/APN: values provisioned in the selected Free5GC configuration.
- USIM: subscriber SUPI/IMSI, key, OPc, and sequence state matching the core.

The exact srsRAN configuration keys vary by release. Do not copy the Docker
service names into a host-based srsRAN configuration.

## Acceptance sequence

1. `NG Setup` completes and the AMF reports the expected PLMN/TAC.
2. UE registration completes with 5G-AKA and NAS security.
3. PDU session establishment completes.
4. UE receives an address from the configured pool.
5. UE reaches the lab data network through N3/N6.
6. `tcpdump` proves NGAP, NAS, PFCP, and GTP-U traffic.
7. Only after this passes, replace one reference NF with a custom NF.

Suggested capture:

```bash
sudo tcpdump -i any -s0 -w ue-attach-reference.pcap \
  'sctp port 38413 or udp port 18152 or udp port 8805'
```

## Custom-core gate

Passing the reference profile proves the SDR, RAN, host networking, PLMN, USIM,
and RF path. It does not prove the custom core. The custom AMF becomes an attach
candidate only after it implements NGAP/N2, NAS 5GMM/5GSM, NAS security, AUSF
interaction, UECM registration, and N11/SMF handoff. The custom SMF/UPF must
then pass the PDU-session and GTP-U acceptance steps independently.
