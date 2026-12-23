"""MME S6a vector parsing and RES*/XRES verification for the lab subscriber.

The live 4G UE uses IMSI 001010000000192 with the keys in
database/hssdbInitial.sql. These tests generate a real HSS S6a answer with those
keys, feed it through the MME's parser, and check the Authentication Response
comparison logic, including srsRAN's 8-byte RES.
"""

import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import test_signalling_auth as sig  # noqa: E402

spec = importlib.util.spec_from_file_location("mme_s6a", ROOT / "mme" / "src" / "s6a.py")
mme_s6a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mme_s6a)

sys.path.insert(0, str(ROOT / "mme" / "src"))
import mme_server  # noqa: E402
from eps_nas import NasHeader, decode_header  # noqa: E402

LIVE_IMSI = "001010000000192"
LIVE_KI = bytes.fromhex("465B5CE8B199B49FAA5F7A28DA232EF5")
LIVE_OPC = bytes.fromhex("E8ED289DEBA952E4283B54E88E6183CA")
LIVE_AMF = bytes.fromhex("8000")
LIVE_SQN = 0
PLMN = bytes.fromhex("00f110")


class MmeS6aAuthTest(unittest.TestCase):
    def setUp(self):
        sig.STORE.clear()
        sig.REFUSE_UPDATES["on"] = False
        sig.STORE[LIVE_IMSI] = sig.subscriber(
            sqn=LIVE_SQN,
            ki=LIVE_KI.hex().upper(),
            k=LIVE_KI.hex().upper(),
            opc=LIVE_OPC.hex().upper(),
            amf="8000",
        )

    def _answer(self, count=1):
        return sig.s6a.handle_sai(
            sig.sai_request(imsi=LIVE_IMSI, count=count, visited=PLMN))

    def _parse(self, raw):
        client = mme_s6a.S6aClient("127.0.0.1", 3868, "mme.core.local", "core.local")
        return client._parse_saia(raw)

    def test_live_vector_round_trips_through_mme_parser(self):
        parsed = self._parse(self._answer(count=1))
        self.assertEqual(parsed.result_code, 2001)
        self.assertEqual(len(parsed.vectors), 1)
        vector = parsed.vectors[0]
        expected = sig.Milenage(LIVE_OPC).generate_eps_av(
            LIVE_KI, LIVE_SQN, LIVE_AMF, PLMN, rand=vector.rand)
        self.assertEqual(vector.autn, expected["autn"], "AUTN is not Milenage f1")
        self.assertEqual(vector.xres, expected["xres"], "XRES is not Milenage f2")
        self.assertEqual(vector.kasme, expected["k_asme"], "KASME is not the TS 33.401 KDF")

    def test_mme_accepts_srsran_8_byte_res(self):
        parsed = self._parse(self._answer(count=1))
        vector = parsed.vectors[0]
        expected = sig.Milenage(LIVE_OPC).generate_eps_av(
            LIVE_KI, LIVE_SQN, LIVE_AMF, PLMN, rand=vector.rand)
        self.assertTrue(mme_server._res_matches(expected["res"][:8], vector.xres))

    def test_mme_rejects_wrong_key_res(self):
        parsed = self._parse(self._answer(count=1))
        vector = parsed.vectors[0]
        wrong = sig.Milenage(bytes.fromhex("00" * 16)).generate_eps_av(
            LIVE_KI, LIVE_SQN, LIVE_AMF, PLMN, rand=vector.rand)
        self.assertFalse(mme_server._res_matches(wrong["res"][:8], vector.xres))

    def test_eps_sai_uses_fixed_sqn_without_advancing(self):
        old_flag = sig.s6a.S6A_SQN_ADVANCE
        old_advance = sig.s6a._advance_sqn
        calls = []

        def fake_advance(imsi, expected, new_sqn):
            calls.append((imsi, expected, new_sqn))
            return False

        sig.s6a.S6A_SQN_ADVANCE = False
        sig.s6a._advance_sqn = fake_advance
        try:
            sig.STORE[LIVE_IMSI] = sig.subscriber(
                imsi=LIVE_IMSI, sqn=0,
                ki=LIVE_KI.hex().upper(), k=LIVE_KI.hex().upper(),
                opc=LIVE_OPC.hex().upper(), amf="8000",
            )
            raw = sig.s6a.handle_sai(
                sig.sai_request(imsi=LIVE_IMSI, count=1, visited=PLMN))
            parsed = self._parse(raw)
            self.assertEqual(parsed.result_code, 2001)
            vector = parsed.vectors[0]
            expected = sig.Milenage(LIVE_OPC).generate_eps_av(
                LIVE_KI, 0, bytes.fromhex("8000"), PLMN, rand=vector.rand)
            self.assertEqual(vector.autn, expected["autn"])
            self.assertEqual(vector.xres, expected["xres"])
            self.assertEqual(calls, [])
        finally:
            sig.s6a.S6A_SQN_ADVANCE = old_flag
            sig.s6a._advance_sqn = old_advance

    def test_decode_header_preserves_eight_bit_message_types(self):
        cases = {
            "075c14": 0x5C,
            "0741": 0x41,
            "0753": 0x53,
            "0743": 0x43,
        }
        for hex_pdu, expected in cases.items():
            header = decode_header(bytes.fromhex(hex_pdu))
            self.assertEqual(header.message_type, expected)
        header = NasHeader(
            protocol_discriminator=0x07,
            security_header_type=0x00,
            spare=0,
            message_type=0x53,
        )
        self.assertEqual(decode_header(header.encode()).message_type, 0x53)

    def test_mme_parser_returns_one_vector_per_requested(self):
        parsed = self._parse(self._answer(count=2))
        self.assertEqual(len(parsed.vectors), 2)
        keys = [(v.rand, v.autn) for v in parsed.vectors]
        self.assertEqual(len(keys), len(set(keys)), "duplicate vectors parsed")


if __name__ == "__main__":
    unittest.main(verbosity=2)