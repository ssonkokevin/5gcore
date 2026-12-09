"""5GMM Registration Request decoding tests."""

import sys
import unittest
from pathlib import Path

from pycrate_mobile.TS24501_FGMM import (
    FGMMAuthenticationRequest,
    FGMMAuthenticationResponse,
)

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from lib.codecs import nas5g  # noqa: E402


REGISTRATION_REQUEST = bytes.fromhex(
    "7e004171000d0100f110f0ff00001032547698"
)


class RegistrationRequest(unittest.TestCase):
    def test_decodes_plain_suci_registration_request(self):
        decoded = nas5g.parse_registration_request(REGISTRATION_REQUEST)

        self.assertEqual(decoded.nas_ksi, 7)
        self.assertEqual(decoded.registration_type, 1)
        self.assertEqual(decoded.identity_type, 1)
        self.assertEqual(decoded.mobile_identity["Fmt"], 0)
        self.assertEqual(decoded.mobile_identity["Value"]["ProtSchemeID"], 0)
        self.assertEqual(decoded.mobile_identity["Value"]["PLMN"], b"\x00\xf1\x10")
        self.assertEqual(
            decoded.supi_or_suci,
            "suci-0-001-01-0-0-0-0123456789",
        )

    def test_rejects_another_message_type_and_malformed_input(self):
        other_message = REGISTRATION_REQUEST[:2] + b"\x42" + REGISTRATION_REQUEST[3:]
        for data in (other_message, b"", b"\x7e\x00\x41"):
            with self.subTest(data=data), self.assertRaises(nas5g.Nas5gError):
                nas5g.parse_registration_request(data)

    def test_authentication_request_encodes_rand_and_autn(self):
        rand = bytes.fromhex("23553cbe9637a89d218ae64dae47bf35")
        autn = bytes.fromhex("ffeeddccbbaa99887766554433221100")

        message = FGMMAuthenticationResponse()
        message["RES"].set_val([0x2D, 16, bytes.fromhex("11" * 16)])
        message["RES"].set_trans(False)
        res_star = bytes.fromhex("11" * 16)

        request = nas5g.authentication_request(rand, autn)
        decoded_request = FGMMAuthenticationRequest()
        decoded_request.from_bytes(request)
        request_fields = decoded_request.get_val_d()
        self.assertEqual(request_fields["RAND"]["V"], rand)
        self.assertEqual(b"".join(decoded_request["AUTN"].get_val()[2]), autn)
        self.assertEqual(nas5g.parse_authentication_response(message.to_bytes()), res_star)

    def test_authentication_response_rejects_non_response_message(self):
        with self.assertRaises(nas5g.Nas5gError):
            nas5g.parse_authentication_response(bytes.fromhex("7e0056"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
