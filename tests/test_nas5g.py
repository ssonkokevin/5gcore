"""5GMM Registration Request and Authentication NAS decoding tests."""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

try:  # pycrate is installed in containers; may be absent on dev hosts
    from pycrate_mobile.TS24501_FGMM import (
        FGMMAuthenticationRequest,
        FGMMAuthenticationResponse,
    )
    _PYCRATE = True
except ImportError:  # pragma: no cover - dev host without pycrate
    _PYCRATE = False

from lib.codecs import nas5g  # noqa: E402


REGISTRATION_REQUEST = bytes.fromhex(
    "7e004171000d0100f110f0ff00001032547698"
)

AUTH_RESPONSE_BYTES = bytes.fromhex(
    "7e00572d10" + "11" * 16
)  # header + RES* IEI 0x2D, len 16, 0x11*16

AUTH_FAILURE_SYNCH_BYTES = (
    bytes.fromhex("7e005915300e")
    + bytes.fromhex("aa" * 6 + "bb" * 8)
)  # header + cause #21 + AUTS IEI 0x30, len 14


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

    def test_decodes_ueransim_style_registration_request(self):
        # UERANSIM (v4.3.0) initial Registration Request for
        # imsi-001010000000191: 0x79 packs ngKSI 7 (high nibble) with
        # FOR=1 + initial registration (low nibble); the mandatory
        # mobile identity is LV-E (00 0d, no IEI) followed by the UE
        # security capability IE (2e 02 f0 f0).
        data = bytes.fromhex(
            "7e 00 41 79 00 0d"
            " 01"                # SUCI, IMSI format
            " 00 01 10"          # PLMN 001/010
            " 00 00"             # routing indicator 0000
            " 00"                # protection scheme: null
            " 00"                # home network public key ID
            " 00 00 00 91 f1"    # MSIN 000000191 (BCD, filler padded)
            " 2e 02 f0 f0"       # UE security capability IE
        )
        decoded = nas5g.parse_registration_request(data)

        self.assertEqual(decoded.nas_ksi, 7)
        self.assertEqual(decoded.registration_type, 1)
        self.assertEqual(decoded.identity_type, 1)
        self.assertEqual(decoded.mobile_identity["Value"]["PLMN"], b"\x00\x01\x10")
        self.assertEqual(
            decoded.supi_or_suci,
            "suci-0-001-010-0000-0-0-000000191",
        )

    def test_rejects_another_message_type_and_malformed_input(self):
        other_message = REGISTRATION_REQUEST[:2] + b"\x42" + REGISTRATION_REQUEST[3:]
        for data in (other_message, b"", b"\x7e\x00\x41"):
            with self.subTest(data=data), self.assertRaises(nas5g.Nas5gError):
                nas5g.parse_registration_request(data)

    @unittest.skipUnless(_PYCRATE, "pycrate_mobile not installed")
    def test_authentication_request_encodes_rand_and_autn(self):
        rand = bytes.fromhex("23553cbe9637a89d218ae64dae47bf35")
        autn = bytes.fromhex("ffeeddccbbaa99887766554433221100")

        request = nas5g.authentication_request(rand, autn)
        decoded_request = FGMMAuthenticationRequest()
        decoded_request.from_bytes(request)
        request_fields = decoded_request.get_val_d()
        self.assertEqual(request_fields["RAND"]["V"], rand)
        self.assertEqual(b"".join(decoded_request["AUTN"].get_val()[2]), autn)

        # The same byte stream decodes back as an Authentication Response
        # carrying RES* in IEI 0x2D.
        response = FGMMAuthenticationResponse()
        response["RES"].set_val([0x2D, 16, bytes.fromhex("11" * 16)])
        response["RES"].set_trans(False)
        res_star = bytes.fromhex("11" * 16)
        self.assertEqual(
            nas5g.parse_authentication_response(response.to_bytes()), res_star
        )

    def test_authentication_response_from_real_bytes(self):
        msg_type, body = nas5g.parse_nas_pdu(AUTH_RESPONSE_BYTES)
        self.assertEqual(msg_type, nas5g.AUTHENTICATION_RESPONSE)
        self.assertEqual(body, bytes.fromhex("11" * 16))

    @unittest.skipUnless(_PYCRATE, "pycrate_mobile not installed")
    def test_authentication_response_rejects_non_response_message(self):
        with self.assertRaises(nas5g.Nas5gError):
            nas5g.parse_authentication_response(bytes.fromhex("7e0056"))

    def test_authentication_failure_synch_failure_extracts_cause_and_auts(self):
        msg_type, body = nas5g.parse_nas_pdu(AUTH_FAILURE_SYNCH_BYTES)
        self.assertEqual(msg_type, nas5g.AUTHENTICATION_FAILURE)
        self.assertIsInstance(body, nas5g.AuthenticationFailure)
        self.assertEqual(body.cause, 21)
        self.assertEqual(body.auts, bytes.fromhex("aa" * 6 + "bb" * 8))

    def test_authentication_failure_cause_only(self):
        data = bytes.fromhex("7e005920")  # cause #32, no AUTS IE
        msg_type, body = nas5g.parse_nas_pdu(data)
        self.assertEqual(msg_type, nas5g.AUTHENTICATION_FAILURE)
        self.assertEqual(body.cause, 32)
        self.assertIsNone(body.auts)

    def test_message_type_names(self):
        self.assertEqual(nas5g.message_type_name(0x56), "AUTHENTICATION REQUEST")
        self.assertEqual(nas5g.message_type_name(0x57), "AUTHENTICATION RESPONSE")
        self.assertEqual(nas5g.message_type_name(0x59), "AUTHENTICATION FAILURE")
        self.assertEqual(nas5g.message_type_name(0x5D), "SECURITY MODE COMMAND")
        self.assertEqual(nas5g.message_type_name(0x5E), "SECURITY MODE COMPLETE")
        self.assertEqual(nas5g.message_type_name(0x99), "unknown (0x99)")

    def test_security_mode_command_encodes_header_and_algorithms(self):
        nas_pdu = nas5g.security_mode_command(ngksi=7)
        self.assertEqual(nas_pdu[0], 0x7E)  # EPD
        self.assertEqual(nas_pdu[1], 0x07)  # plain header, NAS-KSI=7
        self.assertEqual(nas_pdu[2], 0x5D)  # Security Mode Command
        self.assertEqual(nas_pdu[3], 0x11)  # integrity=NIA2, ciphering=NEA2

    def test_security_mode_complete_parsing(self):
        smc_complete = bytes.fromhex("7e005e")
        msg_type, body = nas5g.parse_nas_pdu(smc_complete)
        self.assertEqual(msg_type, nas5g.SECURITY_MODE_COMPLETE)
        self.assertIsNone(body)

    def test_security_mode_complete_rejects_wrong_type(self):
        with self.assertRaises(nas5g.Nas5gError):
            nas5g.parse_security_mode_complete(bytes.fromhex("7e0057"))

    def test_message_type_names_registration(self):
        self.assertEqual(nas5g.message_type_name(0x42), "REGISTRATION ACCEPT")
        self.assertEqual(nas5g.message_type_name(0x43), "REGISTRATION COMPLETE")

    def test_registration_accept_encoding(self):
        guti = bytes.fromhex("00f110000100010001020304")
        nas_pdu = nas5g.registration_accept(guti, nas_ksi=7)
        self.assertEqual(nas_pdu[0], 0x7E)  # EPD
        self.assertEqual(nas_pdu[1], 0x07)  # plain header, NAS-KSI=7
        self.assertEqual(nas_pdu[2], 0x42)  # Registration Accept
        self.assertEqual(nas_pdu[3], 0x01)  # 5GS registration result: 3GPP access
        # GUTI IE (IEI 0x77, length 12)
        self.assertEqual(nas_pdu[4], 0x77)
        self.assertEqual(nas_pdu[5], 12)
        self.assertEqual(nas_pdu[6:18], guti)
        # TAI list IE (IEI 0x57)
        tai_iei = nas_pdu[18]
        self.assertEqual(tai_iei, 0x57)
        # Allowed NSSAI IE (IEI 0x20)
        nssai_iei = nas_pdu[-7]  # last IE's IEI
        self.assertEqual(nssai_iei, 0x20)

    def test_registration_accept_rejects_bad_guti(self):
        with self.assertRaises(nas5g.Nas5gError):
            nas5g.registration_accept(b"\x00" * 8)  # too short
        with self.assertRaises(nas5g.Nas5gError):
            nas5g.registration_accept(b"\x00" * 20)  # too long

    def test_registration_complete_parsing(self):
        reg_complete = bytes.fromhex("7e0043")
        msg_type, body = nas5g.parse_nas_pdu(reg_complete)
        self.assertEqual(msg_type, nas5g.REGISTRATION_COMPLETE)
        self.assertIsNone(body)

    def test_registration_complete_rejects_wrong_type(self):
        with self.assertRaises(nas5g.Nas5gError):
            nas5g.parse_registration_complete(bytes.fromhex("7e0042"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
