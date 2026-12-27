"""Attach, GUTI re-attach, detach and Service Request, driven through S1AP.

The test plays eNB and UE: it feeds real S1AP PDUs to the MME's handler and
protects uplink NAS with the keys the MME derives. SGW and HSS are stubs.
The captured GUTI Attach Request is the one srsUE sent on the lab VM.
"""

import os
import sys
import struct
import json
import time
import unittest
from types import SimpleNamespace as NS
from unittest import mock

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
for _p in (ROOT, os.path.join(ROOT, "mme", "src")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import mme_server as mme  # noqa: E402
from corelib.milenage import nea2_decrypt, nea2_encrypt, nia2_mac  # noqa: E402
from lib.codecs import s1ap  # noqa: E402

IMSI = "001010000000192"
CELL = (0x00A1B2C, 28)
KASME = bytes(range(32))
ENC, INT = mme.derive_nas_keys(KASME)
XRES = bytes.fromhex("bb4f907b835759e4")

IMSI_ATTACH = bytes.fromhex("074171" "080910100000001029" "02e0e0")
# Attach Request carrying an ESM message container with PTI=5 (PDN Connectivity
# Request 0xD0). Used to verify PTI echo in Attach Reject.
IMSI_ATTACH_PTI5 = IMSI_ATTACH + bytes([0x00, 0x03, 0x02, 0x05, 0xD0])
# Captured from srsUE: integrity-protected, M-TMSI 1.
VM_GUTI_ATTACH = bytes.fromhex(
    "17951e500c030741010bf600f1100001010000000302f07000050201d011d191e0")
IDENTITY_RESPONSE = bytes.fromhex("0756080910100000001029")


def guti(m_tmsi):
    return bytes.fromhex("0bf600f110000101") + m_tmsi


class Conn:
    peer = ("127.0.0.1", 1)

    def __init__(self):
        self.sent = []

    def send(self, pdu):
        self.sent.append(s1ap.parse(pdu))


class S11Stub:
    def __init__(self):
        self.calls = []
        self.create_session_cause = 16  # Request accepted by default

    def _reply(self, *ies):
        return NS(ies=list(ies))

    def send_create_session(self, imsi, **kw):
        self.calls.append("create")
        return 1, self._reply(mme.cause_ie(self.create_session_cause),
                              mme.fteid_ie(0x55, "10.0.0.1"),
                              mme.pdn_address_ie("10.60.0.2"))

    def send_modify_bearer_request(self, **kw):
        self.calls.append("modify")
        return self._reply(mme.cause_ie(16))

    def send_delete_session(self, **kw):
        self.calls.append("delete")
        return self._reply(mme.cause_ie(16))


class Flows(unittest.TestCase):
    def setUp(self):
        self.server = mme.MmeS1Server(
            "127.0.0.1", 0, mme.ue_contexts.UeContextStore())
        self.conn = Conn()
        self.server._enbs[self.conn] = mme.s1_link.EnbAssociation(
            connection=self.conn)
        self.s11 = S11Stub()
        vector = NS(rand=bytes(16), autn=bytes(16), xres=XRES, kasme=KASME)
        s6a = NS(send_authentication_info=lambda **kw: NS(
            result_code=2001, vectors=[vector], error_message=None))
        for name, value in (("s1_server", self.server), ("s11_client", self.s11),
                            ("s6a_client", s6a)):
            patcher = mock.patch.object(mme, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        for table in (mme.attach_states, mme.pending_identity,
                      mme.s_tmsi_to_imsi):
            table.clear()
            self.addCleanup(table.clear)
        self.ul = 0  # the UE's uplink NAS COUNT

    # -- eNB and UE ----------------------------------------------------------
    def initial(self, enb_id, nas_pdu, s_tmsi=None):
        self.server._handle(s1ap.initial_ue_message(
            enb_id, nas_pdu, CELL, s_tmsi=s_tmsi), self.conn)

    def uplink(self, nas_pdu):
        state = mme.attach_states[IMSI]
        self.server._handle(s1ap.uplink_nas_transport(
            state.mme_ue_id, state.enb_ue_id, nas_pdu), self.conn)

    def protect(self, plain, header):
        count, self.ul = self.ul, self.ul + 1
        body = plain
        if header in (0x27, 0x47):
            body = nea2_encrypt(ENC, count=count, bearer=0, direction=0,
                                data=plain)
        sn = bytes([count & 0xFF])
        mac = nia2_mac(INT, count=count, bearer=0, direction=0,
                       data=sn + body)[:4]
        return bytes([header]) + mac + sn + body

    def wait(self, condition, what):
        deadline = time.monotonic() + 3
        while not condition():
            if time.monotonic() > deadline:
                self.fail("timed out waiting for " + what)
            time.sleep(0.01)

    def downlink(self):
        return [s1ap.nas_pdu(m) for m in self.conn.sent if s1ap.nas_pdu(m)]

    def released(self):
        return [s1ap.ue_ids(m) for m in self.conn.sent
                if m.procedure == s1ap.PROC_UE_CONTEXT_RELEASE]

    def finish_attach(self):
        """Answer authentication, SMC and Attach Accept until active."""
        self.wait(lambda: IMSI in mme.attach_states
                  and mme.attach_states[IMSI].auth_sent, "Authentication Request")
        state = mme.attach_states[IMSI]
        self.uplink(bytes([0x07, 0x53, len(XRES)]) + XRES)
        self.ul = 0
        self.wait(lambda: self.downlink()[-1][0] == 0x37, "Security Mode Command")
        self.uplink(self.protect(bytes([0x07, 0x5E]), 0x47))
        self.wait(lambda: state.dl_nas_count == 2, "Attach Accept")
        self.uplink(self.protect(bytes([0x07, 0x43, 0x00, 0x00]), 0x27))
        self.wait(lambda: self.conn.sent[-1].procedure
                  == s1ap.PROC_INITIAL_CONTEXT_SETUP, "Initial Context Setup")
        state.enb_dl_teid, state.enb_dl_ip = 9, "10.0.0.2"
        self.wait(lambda: self.s11.calls[-1] == "modify", "Modify Bearer")
        return state

    def attach(self):
        self.initial(1, IMSI_ATTACH)
        return self.finish_attach()

    def guti_attach(self, state, enb_id):
        plain = bytes([0x07, 0x41, 0x01]) + guti(state.s_tmsi) + b"\x02\xe0\xe0"
        self.initial(enb_id, self.protect(plain, 0x17))

    # -- cases ---------------------------------------------------------------
    def test_imsi_attach(self):
        self.attach()
        self.assertEqual(self.s11.calls, ["create", "modify"])

    def test_attach_reject_on_non_accepted_create_session(self):
        # S11 Create Session returns a non-accepted cause (84 = no resources).
        self.s11.create_session_cause = 84
        self.initial(1, IMSI_ATTACH_PTI5)
        self.wait(lambda: IMSI in mme.attach_states
                  and mme.attach_states[IMSI].auth_sent, "Authentication Request")
        state = mme.attach_states[IMSI]
        self.uplink(bytes([0x07, 0x53, len(XRES)]) + XRES)
        self.ul = 0
        self.wait(lambda: self.downlink()[-1][0] == 0x37, "Security Mode Command")
        self.uplink(self.protect(bytes([0x07, 0x5E]), 0x47))
        # Wait for the protected Attach Reject downlink (header 0x27).
        self.wait(lambda: self.downlink() and self.downlink()[-1][0] == 0x27,
                  "Attach Reject")
        rej = self.downlink()[-1]
        self.assertEqual(rej[0], 0x27)
        # Unwrap: header(1) + MAC(4) + SN(1) = 6 bytes, then ciphertext.
        count = 1  # SMC used downlink count 0, reject uses 1
        plain = nea2_decrypt(ENC, count=count, bearer=0, direction=1,
                             data=rej[6:])
        # Inner: Attach Reject (0x44) + EMM cause (0x13) + IEI 0x78 + ESM container.
        self.assertEqual(plain[0], 0x07)  # PD=0x07, sec_hdr=0x00
        self.assertEqual(plain[1], 0x44)  # ATTACH_REJECT
        self.assertEqual(plain[2], 0x13)  # EMM cause 19 (ESM failure)
        self.assertEqual(plain[3], 0x78)  # ESM message container IEI
        esm_len = struct.unpack("!H", plain[4:6])[0]
        self.assertEqual(esm_len, 4)
        esm = plain[6:6 + esm_len]
        # PDN Connectivity Reject: EBI+PD(0x02), PTI=5, type 0xD1, cause 26.
        self.assertEqual(esm[0], 0x02)  # EBI=0, PD=ESM(0x02)
        self.assertEqual(esm[1], 5)      # PTI echoed from Attach Request
        self.assertEqual(esm[2], 0xD1)  # PDN Connectivity Reject
        self.assertEqual(esm[3], 26)     # ESM cause 26 (insufficient resources)
        # Attach state removed and UE context released.
        self.wait(lambda: IMSI not in mme.attach_states, "attach state removed")
        self.assertTrue(any(m.procedure == s1ap.PROC_UE_CONTEXT_RELEASE
                            for m in self.conn.sent),
                        "UEContextReleaseCommand not sent")

    def test_session_is_created_only_after_authentication(self):
        self.initial(1, IMSI_ATTACH)
        self.wait(lambda: mme.attach_states[IMSI].auth_sent, "auth")
        self.assertEqual(self.s11.calls, [])

    def test_captured_guti_attach_from_unknown_ue(self):
        self.initial(2, VM_GUTI_ATTACH)
        self.assertEqual(self.downlink()[-1], bytes([0x07, 0x55, 0x01]))
        mme_id, enb_id = s1ap.ue_ids(self.conn.sent[-1])
        self.server._handle(s1ap.uplink_nas_transport(
            mme_id, enb_id, IDENTITY_RESPONSE), self.conn)
        state = self.finish_attach()
        self.assertEqual((state.mme_ue_id, state.enb_ue_id), (mme_id, 2))

    def test_known_guti_reattaches_and_replaces_the_session(self):
        first = self.attach()
        self.guti_attach(first, 2)
        second = self.finish_attach()
        self.assertIsNot(first, second)
        self.assertNotIn(bytes([0x07, 0x55, 0x01]), self.downlink())
        self.assertEqual(self.s11.calls,
                         ["create", "modify", "delete", "create", "modify"])

    def test_bad_mac_asks_identity_and_keeps_the_session(self):
        first = self.attach()
        pdu = bytearray(self.protect(
            bytes([0x07, 0x41, 0x01]) + guti(first.s_tmsi) + b"\x02\xe0\xe0",
            0x17))
        pdu[1] ^= 0xFF
        self.initial(2, bytes(pdu))
        self.assertEqual(self.downlink()[-1], bytes([0x07, 0x55, 0x01]))
        self.assertIs(mme.attach_states[IMSI], first)
        self.assertNotIn("delete", self.s11.calls)

    def test_idle_detach_sends_accept_and_releases_the_new_connection(self):
        state = self.attach()
        plain = bytes([0x07, 0x45, 0x01]) + guti(state.s_tmsi)
        self.initial(5, self.protect(plain, 0x17))
        self.assertEqual(self.s11.calls[-1], "delete")
        self.assertEqual(self.released()[-1][1], 5)
        accept = self.downlink()[-1]
        self.assertEqual(accept[0], 0x27)
        self.assertEqual(nea2_decrypt(ENC, count=2, bearer=0, direction=1,
                                      data=accept[6:]), bytes([0x07, 0x46]))
        self.assertNotIn(IMSI, mme.attach_states)

    def test_switch_off_detach_has_no_accept(self):
        state = self.attach()
        before = len(self.downlink())
        plain = bytes([0x07, 0x45, 0x09]) + guti(state.s_tmsi)
        self.initial(5, self.protect(plain, 0x17))
        self.assertEqual(self.s11.calls[-1], "delete")
        self.assertEqual(len(self.downlink()), before)

    def test_connected_detach(self):
        state = self.attach()
        plain = bytes([0x07, 0x45, 0x01]) + guti(state.s_tmsi)
        self.uplink(self.protect(plain, 0x27))
        self.assertEqual(self.s11.calls[-1], "delete")
        self.assertEqual(self.downlink()[-1][0], 0x27)
        self.assertEqual(self.released()[-1], (state.mme_ue_id, 1))

    def test_service_request_brings_the_bearer_back(self):
        state = self.attach()
        head = bytes([0xC7, self.ul & 0x1F])
        mac = nia2_mac(INT, count=self.ul, bearer=0, direction=0, data=head)
        self.initial(7, head + mac[2:4], s_tmsi=(b"\x01", state.s_tmsi))
        self.wait(lambda: self.conn.sent[-1].procedure
                  == s1ap.PROC_INITIAL_CONTEXT_SETUP, "Initial Context Setup")
        state.enb_dl_teid = 10
        self.wait(lambda: self.s11.calls.count("modify") == 2, "Modify Bearer")
        self.assertEqual(state.enb_ue_id, 7)

    def test_unknown_service_request_is_rejected(self):
        self.initial(7, bytes([0xC7, 0, 1, 2]), s_tmsi=(b"\x01", b"\0\0\0\x63"))
        self.assertEqual(self.downlink()[-1], bytes([0x07, 0x4E, 0x09]))
        self.assertEqual(self.released()[-1][1], 7)

    def test_extract_pti_position_based(self):
        # Capability bytes contain 02 09 d0 (false PTI=9 pattern) inside UE
        # network capability; real ESM container has PTI=5. Must return 5.
        pdu = bytes.fromhex("07 f0 00 03 02 09 d0 00 00 03 02 05 d0")
        self.assertEqual(mme._extract_pti(pdu), 5)

    def test_extract_pti_no_esm_container(self):
        pdu = bytes.fromhex("07 41 71 08 09 10 10 00 00 00 10 29 02 e0 e0")
        self.assertEqual(mme._extract_pti(pdu), 1)


class StaticIpLookup(unittest.TestCase):
    """_lookup_static_ip: no cross-APN fallback (step 1.3 item 4B)."""

    def setUp(self):
        self.patcher = mock.patch("urllib.request.urlopen")
        self.mock_urlopen = self.patcher.start()
        self.addCleanup(self.patcher.stop)

    def _mock_profiles(self, profiles):
        mock_resp = mock.Mock()
        mock_resp.read.return_value = json.dumps(profiles).encode()
        self.mock_urlopen.return_value.__enter__.return_value = mock_resp

    def test_static_ip_returned_for_matching_apn(self):
        self._mock_profiles([
            {"apn": "internet", "ipv4_addr_alloc": "static",
             "static_ipv4": "10.60.100.5"},
        ])
        self.assertEqual(mme._lookup_static_ip("001010000000192", "internet"),
                         "10.60.100.5")

    def test_no_fallback_to_other_apn(self):
        # internet APN is dynamic; ims APN has a static IP. Must not fall back.
        self._mock_profiles([
            {"apn": "internet", "ipv4_addr_alloc": "dynamic"},
            {"apn": "ims", "ipv4_addr_alloc": "static",
             "static_ipv4": "10.60.100.99"},
        ])
        self.assertIsNone(mme._lookup_static_ip("001010000000192", "internet"))

    def test_no_static_ip_when_not_allocated(self):
        self._mock_profiles([
            {"apn": "internet", "ipv4_addr_alloc": "dynamic"},
        ])
        self.assertIsNone(mme._lookup_static_ip("001010000000192", "internet"))

    def test_udm_unavailable_returns_none(self):
        self.mock_urlopen.side_effect = OSError("connection refused")
        self.assertIsNone(mme._lookup_static_ip("001010000000192", "internet"))


if __name__ == "__main__":
    unittest.main()
