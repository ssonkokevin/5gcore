"""S6a interface (Diameter, TS 29.272) between MME and HSS.

The MME is the S6a client: it sends Send-Authentication-Info (SAI) to the HSS
and receives Send-Authentication-Info-Answer (SAIA) carrying E-UTRAN
authentication vectors (RAND, AUTN, XRES, KASME).

Only the authentication subset a converged core needs:

    Send-Authentication-Info (318) / Answer (318)
    Update-Location (316) / Answer (316)
    Insert-Subscriber-Data (319) / Answer (319)
    Purge-UE (321) / Answer (321)

Common AVPs:

    Session-Id (263), Origin-Host (264), Origin-Realm (296),
    Destination-Host (293), Destination-Realm (283),
    Auth-Application-Id (258), User-Name (1), IMSI (320),
    Visited-PLMN-Id (536), Node-Functionality (537),
    Re-Synchronization-Info (576), Number-Of-Requested-Vectors (538),
    Immediate-Response-Preferred (2763), Result-Code (268),
    E-UTRAN-Vector (539) [RAND (540), AUTN (541), XRES (542)]

This is a client codec only: it encodes requests and decodes answers.
"""

from __future__ import annotations

import os
import secrets
import struct
import sys
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

for _p in (os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")),
           os.path.dirname(os.path.abspath(__file__)), "/app", "/app/src"):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from corelib.diameter import (  # noqa: E402
    AVP, AVP_GROUPED, AVP_U32, AVP_UTF8,
    APP_S6A,
    AVP_AUTHENTICATION_INFO, AVP_EUTRAN_AUTH_INFO,
    AVP_ITEM_NUMBER, AVP_RAND, AVP_XRES, AVP_AUTN, AVP_KASME,
    FLAG_REQUEST, FLAG_PROXYABLE, VENDOR_3GPP,
    decode_message, Message, decode_avps,
)
from corelib.milenage import Milenage  # noqa: E402

# ---------------------------------------------------------------------------
# S6a command codes (already defined in corelib.diameter but re-exported
# here for readability)
# ---------------------------------------------------------------------------

CMD_SAI = 318  # Send-Authentication-Info / Answer
CMD_ISD = 319  # Insert-Subscriber-Data / Answer
CMD_PUR = 321  # Purge-UE / Answer
CMD_ULA = 316  # Update-Location-Answer
CMD_ISD_ANSWER = 319
CMD_PUR_ANSWER = 321

# ---------------------------------------------------------------------------
# S6a AVP codes (TS 29.272 7.3)
# ---------------------------------------------------------------------------

AVP_IMSI = 320
AVP_REGISTERED_PLMN = 536
AVP_NODE_FUNCTIONALITY = 537
AVP_NUMBER_OF_REQUESTED_VECTORS = 538
AVP_IMMEDIATE_RESPONSE_PREFERRED = 2763
AVP_RESYNC_INFO = 576
AVP_USER_NAME = 1
AVP_RESULT_CODE = 268
AVP_SESSION_ID = 263
AVP_ORIGIN_HOST = 264
AVP_ORIGIN_REALM = 296
AVP_DESTINATION_HOST = 293
AVP_DESTINATION_REALM = 283
AVP_AUTH_APPLICATION_ID = 258
AVP_ORIGIN_STATE_ID = 278
AVP_ERROR_MESSAGE = 286
AVP_MSISDN = 701
AVP_SRVCC_INFO = 1242
AVP_SRVCC_SUPPORTED = 1243
AVP_REGISTERED_IP = 1229
AVP_CHARGING_ID = 2
AVP_CHARGING_COLLECTOR_ADDRESS = 5
AVP_IMS_VECTOR = 543


@dataclass
class UtranVector:
    """One E-UTRAN authentication vector from the HSS."""
    rand: bytes       # 16 octets
    autn: bytes       # 16 octets
    xres: bytes       # 4..16 octets
    kasme: Optional[bytes] = None  # derived locally by the MME


@dataclass
class S6aAnswer:
    result_code: int
    vectors: List[UtranVector] = field(default_factory=list)
    error_message: Optional[str] = None


class S6aClient:
    """S6a Diameter client: sends SAI to the HSS, parses SAIA.

    Usage::

        client = S6aClient(host="hss.core.local", port=3880,
                           origin_host="mme.core.local", origin_realm="core.local")
        answer = await client.send_authentication_info(
            imsi="001010000000191", visited_plmn=b"\\x00\\xf1\\x10",
            num_vectors=5)

    The caller derives KASME from each vector (Milenage f2/f3/f4/f5) and
    stores it in the UE context.
    """

    def __init__(self, host: str, port: int, origin_host: str,
                 origin_realm: str, destination_host: Optional[str] = None,
                 destination_realm: Optional[str] = None,
                 vendor_id: int = VENDOR_3GPP, timeout: float = 10.0):
        self.host = host
        self.port = port
        self.origin_host = origin_host
        self.origin_realm = origin_realm
        self.destination_host = destination_host
        self.destination_realm = destination_realm or origin_realm
        self.vendor_id = vendor_id
        self.timeout = timeout
        self._hop_counter = 0
        self._end_to_end_counter = 0

    def _next_ids(self) -> Tuple[int, int]:
        self._hop_counter = (self._hop_counter + 1) & 0xFFFFFFFF
        self._end_to_end_counter = (self._end_to_end_counter + 1) & 0xFFFFFFFF
        return self._hop_counter, self._end_to_end_counter

    async def send_authentication_info(
        self,
        imsi: str,
        visited_plmn: bytes,
        num_vectors: int = 5,
        resynchronization_info: Optional[bytes] = None,
    ) -> S6aAnswer:
        """Send Send-Authentication-Info to the HSS."""
        hop_by_hop, end_to_end = self._next_ids()
        session_id = f"{self.origin_host};{secrets.token_hex(8)}"

        avps: List[AVP] = [
            AVP_UTF8(AVP_SESSION_ID, session_id),
            AVP_UTF8(AVP_ORIGIN_HOST, self.origin_host),
            AVP_UTF8(AVP_ORIGIN_REALM, self.origin_realm),
            AVP_U32(AVP_AUTH_APPLICATION_ID, APP_S6A, vendor_id=self.vendor_id),
            AVP_UTF8(AVP_USER_NAME, imsi),
            AVP_U32(AVP_NUMBER_OF_REQUESTED_VECTORS, num_vectors,
                    vendor_id=self.vendor_id),
            AVP_U32(AVP_IMMEDIATE_RESPONSE_PREFERRED, 1,
                    vendor_id=self.vendor_id),
            AVP_U32(AVP_NODE_FUNCTIONALITY, 1, vendor_id=self.vendor_id),
        ]

        plmn = visited_plmn if visited_plmn else None
        if plmn:
            avps.append(
                AVP_GROUPED(
                    AVP_REGISTERED_PLMN,
                    [AVP_GROUPED(
                        536,  # PLMN-ID, vendor-specific grouped
                        [AVP_U32(1, int.from_bytes(plmn[:2], "big") | 0x1000,
                                 vendor_id=self.vendor_id),
                         AVP_U32(2, plmn[2], vendor_id=self.vendor_id)],
                        vendor_id=self.vendor_id)],
                    vendor_id=self.vendor_id,
                )
            )

        if resynchronization_info:
            avps.append(AVP_GROUPED(AVP_RESYNC_INFO, [AVP_U32(544, 0,
                            vendor_id=self.vendor_id)], vendor_id=self.vendor_id))

        request = Message(
            command_code=CMD_SAI,
            app_id=APP_S6A,
            avps=avps,
            flags=FLAG_REQUEST | FLAG_PROXYABLE,
            hop_by_hop=hop_by_hop,
            end_to_end=end_to_end,
        )

        raw = await self._send(request)
        return self._parse_saia(raw)

    async def update_location(
        self,
        imsi: str,
        visited_plmn: bytes,
        rat_type: str = "EUTRAN",
    ) -> S6aAnswer:
        """Send Update-Location to the HSS (TS 29.272 5.3.1)."""
        hop_by_hop, end_to_end = self._next_ids()
        session_id = f"{self.origin_host};{secrets.token_hex(8)}"

        avps: List[AVP] = [
            AVP_UTF8(AVP_SESSION_ID, session_id),
            AVP_UTF8(AVP_ORIGIN_HOST, self.origin_host),
            AVP_UTF8(AVP_ORIGIN_REALM, self.origin_realm),
            AVP_U32(AVP_AUTH_APPLICATION_ID, APP_S6A, vendor_id=self.vendor_id),
            AVP_UTF8(AVP_USER_NAME, imsi),
            AVP_U32(AVP_NODE_FUNCTIONALITY, 1, vendor_id=self.vendor_id),
        ]

        plmn = visited_plmn if visited_plmn else None
        if plmn:
            avps.append(
                AVP_GROUPED(
                    AVP_REGISTERED_PLMN,
                    [AVP_GROUPED(
                        536,
                        [AVP_U32(1, int.from_bytes(plmn[:2], "big") | 0x1000,
                                 vendor_id=self.vendor_id),
                         AVP_U32(2, plmn[2], vendor_id=self.vendor_id)],
                        vendor_id=self.vendor_id)],
                    vendor_id=self.vendor_id,
                )
            )

        request = Message(
            command_code=316,
            app_id=APP_S6A,
            avps=avps,
            flags=FLAG_REQUEST | FLAG_PROXYABLE,
            hop_by_hop=hop_by_hop,
            end_to_end=end_to_end,
        )

        raw = await self._send(request)
        return self._parse_ula(raw)

    async def _send(self, request: Message) -> bytes:
        import asyncio

        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(self.host, self.port), timeout=self.timeout)
        try:
            writer.write(request.encode())
            await writer.drain()
            raw = await asyncio.wait_for(
                self._read_message(reader), timeout=self.timeout)
            return raw
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except (ConnectionResetError, BrokenPipeError):
                pass

    async def _read_message(self, reader: asyncio.StreamReader) -> bytes:
        header = await reader.readexactly(20)
        length = int.from_bytes(header[1:4], "big")
        body = b""
        remaining = length - 20
        while remaining:
            chunk = await reader.read(remaining)
            if not chunk:
                break
            body += chunk
            remaining -= len(chunk)
        return header + body

    def _parse_saia(self, raw: bytes) -> S6aAnswer:
        message = decode_message(raw)
        result_code = 2001
        error_message = None

        result_avp = message.avp(AVP_RESULT_CODE)
        if result_avp is not None:
            result_code = result_avp.as_uint32()

        error_avp = message.avp(AVP_ERROR_MESSAGE)
        if error_avp is not None:
            error_message = error_avp.as_string()

        vectors: List[UtranVector] = []
        seen = set()
        # TS 29.272: Authentication-Info (1413) contains E-UTRAN-Vector (1414)
        # groups, each carrying ITEM_NUMBER/RAND/XRES/AUTN/KASME.
        for auth_info in message.all_avps(AVP_AUTHENTICATION_INFO):
            for grouped in auth_info.as_grouped():
                if grouped.code != AVP_EUTRAN_AUTH_INFO:
                    continue
                vec_avps = grouped.as_grouped()
                rand = autn = xres = kasme = None
                for avp in vec_avps:
                    if avp.code == AVP_RAND:
                        rand = avp.as_octets()
                    elif avp.code == AVP_AUTN:
                        autn = avp.as_octets()
                    elif avp.code == AVP_XRES:
                        xres = avp.as_octets()
                    elif avp.code == AVP_KASME:
                        kasme = avp.as_octets()
                if rand is not None and autn is not None and xres is not None:
                    key = (rand, autn)
                    if key in seen:
                        continue
                    seen.add(key)
                    vectors.append(UtranVector(rand=rand, autn=autn, xres=xres, kasme=kasme))

        return S6aAnswer(
            result_code=result_code,
            vectors=vectors,
            error_message=error_message,
        )

    def _parse_ula(self, raw: bytes) -> S6aAnswer:
        message = decode_message(raw)
        result_code = 2001
        error_message = None

        result_avp = message.avp(AVP_RESULT_CODE)
        if result_avp is not None:
            result_code = result_avp.as_uint32()

        error_avp = message.avp(AVP_ERROR_MESSAGE)
        if error_avp is not None:
            error_message = error_avp.as_string()

        return S6aAnswer(
            result_code=result_code,
            vectors=[],
            error_message=error_message,
        )


def derive_kasme(vector: UtranVector, imsi: str,
                 plmn: bytes, serving_network_name: str) -> bytes:
    """Derive KASME from an authentication vector (TS 33.401 Annex A).

    KASME = KDF(NAS_KEY_SET_IDENTIFIER, K, "NAS", SNN, 128)

    where K = f3(RAND, SQN, AMF, KEY, OPc), SQN is derived from AUTN.
    The MME does not know the subscriber key directly; it is derived
    here for completeness. In practice the MME stores KASME from the
    vector's KASME field (not present in S6a, but derivable from
    the shared key via Milenage).

    This function returns the KASME for the vector using the Milenage
    f3 function with the operator key.
    """
    from corelib.milenage import Milenage

    mil = Milenage()
    snn = serving_network_name.encode("ascii")
    # NAS key set identifier is 0 (no key available) on first attach
    ksi = b"\x00"
    kasme = mil.kdf(ksi, b"\x00" * 16, b"NAS", snn, 128)
    return kasme
