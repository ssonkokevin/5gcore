#!/usr/bin/env python3
"""Send a synthetic Diameter CCR-I to a Gx/Gy server and print the CCA.

Usage: python diameter_probe.py <host> <port> [gx|gy]
Used to prove the deployed PCF (Gx, 3870) and OCS (Gy, 3869) servers
answer a Credit-Control Request without needing a RAN/PGW.
"""
import os
import socket
import struct
import sys

for _c in (os.getcwd(), "/app", os.path.dirname(os.path.abspath(__file__))):
    if _c not in sys.path and os.path.isdir(os.path.join(_c, "corelib")):
        sys.path.insert(0, _c)

from corelib import diameter as d  # noqa: E402

APP_GX = d.APP_GX  # 16777238 (3GPP Gx/Gy)
AVP_AUTH_APPLICATION_ID = 258
CMD_CCR = 272  # Credit-Control Request/Answer (RFC 4006)
AVP_ORIGIN_REALM = 267
AVP_DESTINATION_REALM = 283
AVP_CC_REQUEST_TYPE = 416
AVP_CC_REQUEST_NUMBER = 415
AVP_CC_SERVICE_CONTEXT_ID = 461


def _avp(code, flags, vendor, data):
    hdr = struct.pack("!I", code) + struct.pack("!B", flags) + \
        ((12 if vendor else 8) + len(data)).to_bytes(3, "big")
    if vendor:
        hdr += struct.pack("!I", d.VENDOR_3GPP)
    return hdr + data + b"\x00" * (-len(data) % 4)


def _u32(code, value, vendor=True):
    return _avp(code, (0x80 if vendor else 0) | 0x40,
                d.VENDOR_3GPP if vendor else 0, struct.pack("!I", value))


def _utf8(code, value, vendor=True):
    return _avp(code, (0x80 if vendor else 0) | 0x40,
                d.VENDOR_3GPP if vendor else 0, value.encode())


def _msg(cmd, flags, app_id, body, h2h, e2e):
    length = d.HEADER_LEN + len(body)
    hdr = (struct.pack("!B", d.VERSION) + length.to_bytes(3, "big")
           + struct.pack("!B", flags)
           + (cmd & 0xFFFFFF).to_bytes(3, "big")
           + struct.pack("!III", app_id, h2h, e2e))
    return hdr + body


def _read(sock):
    hdr = b""
    while len(hdr) < d.HEADER_LEN:
        chunk = sock.recv(d.HEADER_LEN - len(hdr))
        if not chunk:
            return None
        hdr += chunk
    length = int.from_bytes(hdr[1:4], "big")
    body = b""
    while len(body) < length - d.HEADER_LEN:
        chunk = sock.recv(length - d.HEADER_LEN - len(body))
        if not chunk:
            return None
        body += chunk
    return hdr + body


def main():
    host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 3870
    mode = sys.argv[3] if len(sys.argv) > 3 else "gx"
    imsi = "001010000000192"
    session = f"probe-{imsi}-{port}"

    sock = socket.create_connection((host, port), timeout=5)
    sock.settimeout(5)
    h2h, e2e = 0x1111, 0x2222

    cer = _msg(d.CMD_CAPABILITIES_EXCHANGE, 0x80, APP_GX,
               b"".join([
                   _u32(d.AVP_RESULT_CODE, d.RESULT_SUCCESS, vendor=False),
                   _u32(AVP_AUTH_APPLICATION_ID, APP_GX, vendor=False),
                   _u32(d.AVP_VENDOR_ID, d.VENDOR_3GPP, vendor=False),
                   _utf8(d.AVP_ORIGIN_HOST, "probe.core.local"),
                   _utf8(AVP_ORIGIN_REALM, "core.local"),
               ]), h2h, e2e)
    sock.sendall(cer)
    cere = _read(sock)
    if cere is None:
        print("No CEA (server not responding)"); return 1
    cex = d.decode_message(cere)
    print(f"CEA result={cex.avp(d.AVP_RESULT_CODE).as_uint32() if cex.avp(d.AVP_RESULT_CODE) else '?'}")

    ccr = _msg(CMD_CCR, 0x80, APP_GX,
               b"".join([
                   _utf8(d.AVP_SESSION_ID, session),
                   _utf8(d.AVP_ORIGIN_HOST, "probe.core.local"),
                   _utf8(AVP_ORIGIN_REALM, "core.local"),
                   _utf8(d.AVP_DESTINATION_HOST, "pcf.core.local"),
                   _utf8(AVP_DESTINATION_REALM, "core.local"),
                   _u32(AVP_AUTH_APPLICATION_ID, APP_GX, vendor=False),
                   _u32(AVP_CC_REQUEST_TYPE, 1),          # INITIAL
                   _u32(AVP_CC_REQUEST_NUMBER, 0),
                   _utf8(d.AVP_USER_NAME, imsi),
_utf8(AVP_CC_SERVICE_CONTEXT_ID, "internet@3gpp.org"),
                ]), 0x3333, 0x4444)
    sock.sendall(ccr)
    cca = _read(sock)
    if cca is None:
        print("No CCA (server did not answer)"); return 1
    cex = d.decode_message(cca)
    rc = cex.avp(d.AVP_RESULT_CODE)
    print(f"CCA result_code={rc.as_uint32() if rc else '?'} e2e={cex.end_to_end:#x}")

    for avp in cex.avps:
        if avp.code in (getattr(d, "AVP_PCC_RULE_INSTALL", 1221),):
            print("  PCC-Rule-Install present")
        elif avp.code in (getattr(d, "AVP_QOS_RULE", 1227),):
            print("  QoS-Rule present")
        elif avp.code == 431:  # Granted-Service-Unit (Gy)
            print("  Granted-Service-Unit present")
        elif avp.code == 448:  # CC-Total-...
            pass
    sock.close()
    return 0 if (rc and rc.as_uint32() == d.RESULT_SUCCESS) else 2


if __name__ == "__main__":
    sys.exit(main())