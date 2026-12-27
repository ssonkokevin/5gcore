# Gy/OCS Charging Audit (Step 1.4 — audit only, no code)

## AVP Code Audit (ocs_client.py vs ocs_server.py vs RFC 8506 / TS 32.299)

| AVP Name | RFC/TS Code | ocs_client.py | ocs_server.py | Status |
|----------|-------------|---------------|---------------|--------|
| Multiple-Services-Credit-Control (MSCC) | 456 | 456 (line 106) | 456 (line 69) | OK |
| Granted-Service-Unit (GSU) | 431 | 430 (line 114, labeled GSU) | 430 (line 74, labeled GSU) | **MISMATCH**: client uses 430 for GSU, server uses 430 (should be 431) |
| CC-Total-Octets (inside GSU) | 421 | 431 (line 228, labeled CC-Total-Octets) | 431 (line 228) | **WRONG**: 431 is GSU, not CC-Total-Octets; also Unsigned64 not uint32 |
| CC-Input-Octets (inside GSU) | 412 | 451 (line 116) | — | **WRONG**: 451 is not CC-Input-Octets; Unsigned64 not uint32 |
| CC-Output-Octets (inside GSU) | 414 | 452 (line 117) | — | **WRONG**: 452 is not CC-Output-Octets; Unsigned64 not uint32 |
| Used-Service-Unit (USU) | 446 | 438 (line 108) | 438 (line 73) | **MISMATCH**: 438 is not USU |
| Rating-Group | 432 | 432 (line 76) | 432 (line 75) | OK |
| Service-Identifier | 439 | 439 (line 67) | 439 (line 76) | OK |
| Validity-Time | 448 | 448 (line 73) | 448 (line 77) | OK |
| Final-Unit-Indication | 430 | — | 451 (line 79) | **WRONG**: 451 is not Final-Unit-Indication |
| Result-Code | 268 | 268 (line 57) | 268 (imported) | OK |
| Session-Id | 263 | 263 (line 60) | 263 (imported) | OK |
| CC-Request-Type | 416 | 416 (line 53) | 416 (line 66) | OK |
| CC-Request-Number | 415 | 415 (line 54) | 415 (line 67) | OK |
| Subscription-Id | 443 | 443 (line 65) | — | OK (client only) |
| Service-Context-Id | 461 | 461 (line 68) | 461 (line 70) | OK |

### Additional Notes

1. **Recursive decoding required**: The client's `decode_all_avps` (ocs_client.py line 214) only decodes top-level AVPs. MSCC (456) and GSU (431) are Grouped AVPs that require recursive decoding to extract nested AVPs (CC-Total-Octets, CC-Input-Octets, CC-Output-Octets, Rating-Group, Validity-Time, Final-Unit-Indication).

2. **Unsigned64 encoding**: CC-Total-Octets (421), CC-Input-Octets (412), CC-Output-Octets (414) are Unsigned64 per RFC 4006. The code uses `encode_uint32_avp` (4 bytes). Should use `encode_uint64_avp` (8 bytes).

3. **Server GSU code**: ocs_server.py line 74 uses `AVP_CC_GRANTED_SERVICE_UNIT = 430` but RFC 4006 defines Granted-Service-Unit as AVP 431. The server's `_mscc_granted` (line 228) uses `_u32(431, granted_units)` which is actually correct for CC-Total-Octets, not GSU. The GSU grouped AVP (line 230) uses `AVP_CC_GRANTED_SERVICE_UNIT` (430) which is wrong — should be 431.

### Critical Issues

1. **Granted-Service-Unit AVP code wrong**: Client uses 430 for GSU (should be 431). Server uses 431 for GSU but sends CC-Total-Octets as 431 (should be 421). Granted units are effectively lost because the client looks for AVP 430 in CCA responses (line 436: `AVP_CC_MSCC_GSU_TOTAL_CCM = 430`).

2. **Used-Service-Unit AVP code wrong**: Client labels 438 as Used-Service-Unit (should be 446). Server never sends USU in CCA.

3. **Client sends Result-Code in CCR** (line 367): `encode_uint32_avp(AVP_CC_RESULT_CODE, CCA_RESULT_CODE_SUCCESS)` is a response AVP, not a request AVP. Should not be in CCR.

4. **No CCR-U ever sent**: `credit_control_update()` exists (client line 463) but is never called from pgw_server.py. Only CCR-I and CCR-T are used.

5. **No read loop / reconnect**: OCSClient has no background read loop (line 296-298: `reader`/`writer` set but no read task). If OCS restarts, client doesn't detect it. `connected` flag stays True.

6. **Granted units parsing wrong**: Client parses `AVP_CC_MSCC_GSU_TOTAL_CCM` (430) for granted units (line 436-437). Server sends 431 for GSU with 431 for CC-Total-Octets. Mismatch means granted_units is always None.

7. **Final-Unit-Indication wrong code**: Server uses 451 (line 79) but FUI is AVP 430 per RFC 4006.

8. **No Granted-Service-Unit with CC-Input/Output-Octets**: Server only sends CC-Total-Octets (431, wrong code). Per TS 32.299, GSU should contain CC-Total-Octets (421), CC-Input-Octets (412), CC-Output-Octets (414).

### Usage: Who counts bytes per bearer?

- pgw/src/pgw_server.py: `credit_control_initial` is called per bearer creation (line 897-902). No byte counting happens during data transfer.
- No CCR-U is sent during data transfer. `credit_control_update` is never called.
- On detach, `credit_control_terminate` is called (line 702) but `used_units` is not populated (hardcoded 0 in server line 436).

### CCR-T on detach

- pgw/src/pgw_server.py line 702: `gy_client.credit_control_terminate(session_id=bearer.gy_session_id)`
- Server line 436: `sess["used_units"] += 10000` (hardcoded, not from request)
- Server doesn't parse Used-Service-Unit from CCR-T request

### Behaviour on OCS down

- Client `connect()` catches exception and sets `connected=False` (line 311-314)
- But `send_ccr` checks `if not self.connected: await self.connect()` (line 361) — reconnects but doesn't resend CER
- No retry logic for failed CCR

### Quota exhausted

- Server returns `granted_units: 0, validity_time: 0` when quota exhausted (line 432-433)
- Client sets `session.granted_units = 0` (line 441)
- No Final-Unit-Indication handling in client

### Validity time expiry

- Server sends validity_time=300 (line 419) for initial, 300 (line 448) for update
- Client stores `session.validity_time` (line 442)
- No re-validation timer triggers CCR-U

## Plan

### Phase 1: Fix AVP codes + recursive decode + Unsigned64 (ocs_client.py + ocs_server.py)
1. Fix GSU code: 431 (not 430) — both client and server
2. Fix CC-Total-Octets: 421 (not 431) — Unsigned64 (8 bytes, not uint32)
3. Fix CC-Input-Octets: 412 (not 451) — Unsigned64
4. Fix CC-Output-Octets: 414 (not 452) — Unsigned64
5. Fix Used-Service-Unit: 446 (not 438)
6. Fix Final-Unit-Indication: 430 (not 451)
7. Remove Result-Code from CCR (client line 367)
8. Add CC-Input/Output-Octets to GSU in server
9. Implement recursive grouped-AVP decoding (MSCC 456 → GSU 431 → CC-Total/Input/Output-Octets)
10. Use Unsigned64 encoding for CC-Total/Input/Output-Octets

### Phase 2: Parse CCR properly (ocs_server.py)
1. Parse MSCC from request (rating group, service identifier)
2. Parse Used-Service-Unit from CCR-U/CCR-T
3. Return granted units in MSCC format (grouped AVP 456 with nested GSU 431)

### Phase 3: Client reconnect + read loop (ocs_client.py)
1. Add background read loop to detect server drop
2. Reconnect with CER on drop
3. Retry failed CCR

### Phase 4: Byte counting + CCR-U (pgw_server.py)
1. Track bytes per bearer (uplink + downlink)
2. Send CCR-U when quota threshold reached
3. Handle validity time expiry with re-validation

### Phase 5: CCR-T with used units (pgw_server.py + ocs_server.py)
1. Parse Used-Service-Unit from CCR-T request
2. Deduct used units from subscriber balance

## Real Decoded Bytes (from scripts/decode_gy.py)

Run: `python scripts/decode_gy.py` (or `py scripts/decode_gy.py` on Windows).

### CCR-I (224 bytes)
```
010000e080000110010000169618ffdadd682a06000001024000000c0100001600000108400000166f63732e636f72652e6c6f63616c00000000012840000012636f72652e6c6f63616c0000000001074000001c6f63732d746573742d73657373696f6e2d303031000001a04000000c000000010000019f4000000c00000000000001bb4000002c000001c24000000c00000001000001bc4000001730303130313030303030303031393200000000014000001730303130313030303030303031393200000001cd40000019696e7465726e657440336770702e6f7267000000
```
AVPs: 258(Auth-App-Id), 264(Origin-Host), 296(Origin-Realm), 263(Session-Id), 416(CC-Request-Type=1), 415(CC-Request-Number=0), 443(Subscription-Id), 1(User-Name), 461(Service-Context-Id)

### CCA-I (232 bytes)
```
010000e840000110010000169618ffdadd682a06000001074000001c6f63732d746573742d73657373696f6e2d30303100000108400000166f63732e636f72652e6c6f63616c00000000012840000012636f72652e6c6f63616c00000000011b40000012636f72652e6c6f63616c000000000125400000166f63732e636f72652e6c6f63616c00000000010c4000000c000007d1000001024000000c01000016000001c8c0000048000028af000001b0c0000010000028af00000001000001aec000001c000028af000001afc0000010000028af000f4240000001c0c0000010000028af0000012c
```
AVPs: 263(Session-Id), 264(Origin-Host), 296(Origin-Realm), 283(Destination-Realm), 293(Destination-Host), 268(Result-Code=2001), 258(Auth-App-Id), 456(MSCC with GSU)

### CCR-T (180 bytes)
```
010000b48000011001000016f9dab0069d00b410000001024000000c0100001600000108400000166f63732e636f72652e6c6f63616c00000000012840000012636f72652e6c6f63616c0000000001074000001c6f63732d746573742d73657373696f6e2d303031000001a04000000c000000030000019f4000000c00000001000000014000001730303130313030303030303031393200000001cd40000019696e7465726e657440336770702e6f7267000000
```
AVPs: 258(Auth-App-Id), 264(Origin-Host), 296(Origin-Realm), 263(Session-Id), 416(CC-Request-Type=3), 415(CC-Request-Number=1), 1(User-Name), 461(Service-Context-Id)

## Phase 1 Findings (from decoded hex above)

1. **Application ID is wrong**: CCR-I AVP 258 (Auth-Application-Id) = `0x01000016` = 16777238 (Gx vendor). Gy must be 4 (APP_3GPP_Gy). The OCS server echoes this back in CCA-I AVP 258, so the mismatch propagates.
2. **MSCC and nested AVPs carry vendor 10415 and V flag**: CCA-I AVP 456 (MSCC) has flags `0xc0` (vendor + mandatory). All nested AVPs inside MSCC (Rating-Group 1, Service-Identifier, Granted-Service-Unit, etc.) also carry vendor 10415 and the V flag. Per RFC 6733, the V flag indicates vendor-specific AVP; 3GPP AVPs should use vendor 10415.
3. **CCA lacks CC-Request-Type (416) and CC-Request-Number (415)**: The CCA-I response does not echo back AVP 416 (CC-Request-Type) or AVP 415 (CC-Request-Number) from the CCR-I request. RFC 4006 §8.2 requires CCA to include CC-Request-Type and CC-Request-Number matching the request.

## Report-Only Items (Phase 1 defects, no code changes)

a. **S5-U uplink from SGW to PGW is raw IP, not GTP-U (TS 29.281)**: In `sgw/src/sgw_server.py` `_forward_up` (line ~603), the SGW strips the GTP-U header and sends the inner IP packet directly to the PGW-U via `self.s5s8_u_sock.sendto(inner, ...)`. Per TS 29.281, S5-U should carry GTP-U encapsulated packets. The PGW expects raw IP on its S5-U interface, so this works in practice but is not spec-compliant.

b. **MME session and GUTI state is lost on restart**: In `mme/src/mme_server.py`, `s_tmsi_to_imsi` (line ~526) and `AttachState` (line ~208) are in-memory only. On MME restart, all GUTI mappings and attach states are lost, requiring full re-attach.

c. **Gy findings already listed in docs/GY_OCS_AUDIT.md** (see Phase 1 Findings above).

d. **UECapabilityInfoIndication (S1AP procedure 22) is not handled**: In `mme/src/mme_server.py`, S1AP procedure 22 is logged as "not handled" (warning). This is informational; the MME does not process UE capability information.

## Pass/Fail Test per Plan Phase

### Phase 1: Fix AVP codes
- **Pass**: CCA-I contains MSCC (456) with nested GSU (431) containing CC-Total-Octets (421, Unsigned64) with granted units > 0
- **Fail**: GSU code != 431, or CC-Total-Octets code != 421, or granted_units is None

### Phase 2: Parse CCR properly
- **Pass**: CCR-U with Used-Service-Unit (446) deducts correct amount; CCA returns remaining granted units
- **Fail**: Used units not deducted, or granted units unchanged

### Phase 3: Client reconnect + read loop
- **Pass**: After OCS restart, client detects drop within 5s and reconnects with CER
- **Fail**: Client stays connected=False or doesn't resend CER

### Phase 4: Byte counting + CCR-U
- **Pass**: After transferring 1MB, CCR-U is sent with used_units >= 1MB
- **Fail**: No CCR-U sent, or used_units = 0

### Phase 5: CCR-T with used units
- **Pass**: CCR-T contains Used-Service-Unit (446) with correct byte count; server deducts final amount
- **Fail**: Used units = 0 or not present in CCR-T

## Decoded CCR-I (Credit-Control Request Initial)

Top-level AVPs (current client encoding, ocs_client.py lines 366-381):
- Result-Code (268): 2001 (PLACEHOLDER — should not be in request)
- Auth-Application-Id (258): 16777238
- Origin-Host (264): "ocs.core.local"
- Origin-Realm (296): "core.local"
- Session-Id (263): "ocs-<hex>"
- CC-Request-Type (416): 1 (INITIAL)
- CC-Request-Number (415): 0
- Subscription-Id-Type (450): 1 (END_USER_E164) — WRONG CODE, should be 450 for type
- Subscription-Id (443): grouped {450: 1, 444: imsi}
- User-Name (1): imsi
- Service-Context-Id (461): "internet@3gpp.org"
- Service-Identifier (439): optional
- Rating-Group (432): optional
- MSCC (456): grouped {451: input_octets, 452: output_octets, 454: time} — WRONG CODES

## Decoded CCA-I (Credit-Control Answer Initial)

Server response (ocs_server.py lines 388-400):
- Result-Code (268): 2001
- Origin-Host (264): server origin host
- Origin-Realm (296): server origin realm
- Session-Id (263): echoed
- CC-Request-Type (416): 1
- CC-Request-Number (415): 0
- MSCC (456): grouped {
    Rating-Group (432),
    Service-Identifier (439) [optional],
    Granted-Service-Unit (430 — WRONG, should be 431): grouped {
      CC-Total-Octets (431 — WRONG, should be 421): granted_units (uint32 — should be uint64)
    },
    Validity-Time (448): 300,
    Final-Unit-Indication (451 — WRONG, should be 430): optional
  }

## Decoded CCR-T (Credit-Control Request Terminate)

Client sends (ocs_client.py line 470-472):
- Same top-level AVPs as CCR-I
- CC-Request-Type (416): 3 (TERMINATE)
- CC-Request-Number (415): incremented
- MSCC (456): grouped {451: input, 452: output, 454: time} — WRONG CODES, no Used-Service-Unit (446)

Server (ocs_server.py line 436):
- sess["used_units"] += 10000 (HARDCODED, not from request)
- Returns granted_units: 0, validity_time: 0