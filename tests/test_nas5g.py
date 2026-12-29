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
        self.assertEqual(decoded.ue_security_capabilities, bytes.fromhex("f0f0"))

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
        caps = bytes.fromhex("f0f0")
        nas_pdu = nas5g.security_mode_command(
            ngksi=0, replayed_ue_security_capabilities=caps
        )
        self.assertEqual(nas_pdu[0], 0x7E)  # EPD
        self.assertEqual(nas_pdu[1], 0x00)  # plain security header (inner)
        self.assertEqual(nas_pdu[2], 0x5D)  # Security Mode Command
        self.assertEqual(nas_pdu[3], 0x22)  # ciphering=NEA2, integrity=NIA2
        self.assertEqual(nas_pdu[4], 0x00)  # ngKSI octet (native, KSI 0)
        self.assertEqual(nas_pdu[5], 0x02)  # replayed caps LV length
        self.assertEqual(nas_pdu[6:8], caps)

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
        # 11-octet GUTI value: F2 + PLMN 001/010 + region 1 + set/ptr + TMSI
        guti = bytes.fromhex("f200011001000001020304")
        self.assertEqual(len(guti), 11)
        nas_pdu = nas5g.registration_accept(guti)
        self.assertEqual(nas_pdu[0], 0x7E)  # EPD
        self.assertEqual(nas_pdu[1], 0x00)  # plain security header (inner)
        self.assertEqual(nas_pdu[2], 0x42)  # Registration Accept
        # 5GS registration result LV: length 1, 3GPP access allowed
        self.assertEqual(nas_pdu[3:5], b"\x01\x01")
        # 5G-GUTI TLV-E (IEI 0x77, 2-octet length 11)
        self.assertEqual(nas_pdu[5], 0x77)
        self.assertEqual(nas_pdu[6:8], b"\x00\x0b")
        self.assertEqual(nas_pdu[8:19], guti)
        # TAI list TLV (IEI 0x54): type 0x00, PLMN 001/010, TAC 000001
        tai_iei = nas_pdu[19]
        self.assertEqual(tai_iei, 0x54)
        self.assertEqual(nas_pdu[20], 7)
        self.assertEqual(nas_pdu[21], 0x00)
        self.assertEqual(nas_pdu[22:25], b"\x00\x01\x10")
        self.assertEqual(nas_pdu[25:28], b"\x00\x00\x01")
        # Allowed NSSAI TLV (IEI 0x15): len 5, S-NSSAI len 4, SST 1, SD 010203
        self.assertEqual(nas_pdu[28], 0x15)
        self.assertEqual(nas_pdu[29], 5)
        self.assertEqual(nas_pdu[30:], b"\x04\x01\x01\x02\x03")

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


class ServiceRequest(unittest.TestCase):
    SR_BYTES = bytes.fromhex(
        "7e004c100007f4004000000001710015444b7d9f2d231c578da2723c9def808bcd1d9c6880"
    )

    def test_decodes_service_request(self):
        decoded = nas5g.parse_service_request(self.SR_BYTES)
        self.assertEqual(decoded.nas_ksi, 1)
        self.assertEqual(decoded.s_tmsi, bytes.fromhex("f4004000000001"))

    def test_rejects_wrong_message_type_and_truncated_input(self):
        other = self.SR_BYTES[:2] + bytes([0x42]) + self.SR_BYTES[3:]
        for data in (other, b"", b"\x7e\x00\x4c", b"\x7f\x00\x4c\x10"):
            with self.subTest(data=data), self.assertRaises(nas5g.Nas5gError):
                nas5g.parse_service_request(data)

    def test_service_accept_layout(self):
        accept = nas5g.service_accept()
        self.assertEqual(accept.hex(), "7e004e")

    def test_service_reject_layout(self):
        reject = nas5g.service_reject(26)  # insufficient resources
        self.assertEqual(reject.hex(), "7e004d1a")


class NasSecurityProtection(unittest.TestCase):
    K_INT = bytes.fromhex("00" * 15 + "01")
    K_ENC = bytes.fromhex("00" * 15 + "02")

    def test_protect_downlink_smc_new_context(self):
        from corelib.milenage import nia2_mac

        plain = nas5g.security_mode_command(
            ngksi=0, replayed_ue_security_capabilities=bytes.fromhex("f0f0")
        )
        protected = nas5g.protect_downlink(
            plain, knas_int=self.K_INT, count=0, ciphered=False, new_context=True
        )
        self.assertEqual(protected[0], 0x7E)
        self.assertEqual(protected[1] & 0x0F, 3)  # integrity, new context
        self.assertEqual(protected[6], 0x00)  # SN = COUNT 0
        self.assertEqual(protected[7:], plain)  # not ciphered
        expected_mac = nia2_mac(self.K_INT, 0, 1, 1, b"\x00" + plain)
        self.assertEqual(protected[2:6], expected_mac)

    def test_protect_downlink_smc_mac_input_format(self):
        from corelib.milenage import _cmac

        plain = nas5g.security_mode_command(
            ngksi=0, replayed_ue_security_capabilities=bytes.fromhex("f0f0")
        )
        protected = nas5g.protect_downlink(
            plain, knas_int=self.K_INT, count=0, ciphered=False, new_context=True
        )
        mac_input = (
            (0).to_bytes(4, "big")
            + bytes([(1 << 3) | (1 << 2)])
            + b"\x00\x00\x00"
            + b"\x00"
            + plain
        )
        self.assertEqual(protected[2:6], _cmac(self.K_INT, mac_input)[:4])

    def test_protect_downlink_ciphered_roundtrip(self):
        from corelib.milenage import nea2_decrypt

        plain = bytes.fromhex("7e0043")
        protected = nas5g.protect_downlink(
            plain, knas_int=self.K_INT, knas_enc=self.K_ENC, count=1
        )
        self.assertEqual(protected[1] & 0x0F, 2)  # integrity + ciphering
        self.assertEqual(protected[6], 0x01)
        self.assertNotEqual(protected[7:], plain)
        decrypted = nea2_decrypt(self.K_ENC, 1, 1, 1, protected[7:])
        self.assertEqual(decrypted, plain)

    def test_unprotect_uplink_smc_complete(self):
        from corelib.milenage import nea2_encrypt, nia2_mac

        plain = bytes.fromhex("7e005e")
        payload = nea2_encrypt(self.K_ENC, 0, 1, 0, plain)
        mac = nia2_mac(self.K_INT, 0, 1, 0, b"\x00" + payload)
        protected = bytes([0x7E, 4]) + mac + b"\x00" + payload

        inner, next_count = nas5g.unprotect_uplink(
            protected, knas_int=self.K_INT, knas_enc=self.K_ENC, ul_count=0
        )
        self.assertEqual(inner, plain)
        self.assertEqual(next_count, 1)

    def test_unprotect_uplink_count_sync_across_sn_wrap(self):
        from corelib.milenage import nea2_encrypt, nia2_mac

        plain = bytes.fromhex("7e005e")
        payload = nea2_encrypt(self.K_ENC, 256, 1, 0, plain)
        mac = nia2_mac(self.K_INT, 256, 1, 0, b"\x00" + payload)
        protected = bytes([0x7E, 4]) + mac + b"\x00" + payload

        inner, next_count = nas5g.unprotect_uplink(
            protected, knas_int=self.K_INT, knas_enc=self.K_ENC, ul_count=255
        )
        self.assertEqual(inner, plain)
        self.assertEqual(next_count, 257)

    def test_unprotect_uplink_rejects_bad_mac(self):
        plain = bytes.fromhex("7e005e")
        protected = nas5g.protect_downlink(
            plain, knas_int=self.K_INT, knas_enc=self.K_ENC, count=0
        )
        # Flip a bit in the MAC; also note protect_downlink uses the
        # downlink direction, so uplink verification must fail anyway.
        tampered = protected[:2] + bytes([protected[2] ^ 0xFF]) + protected[3:]
        with self.assertRaises(nas5g.Nas5gError):
            nas5g.unprotect_uplink(
                tampered, knas_int=self.K_INT, knas_enc=self.K_ENC, ul_count=0
            )

    def test_authentication_request_layout(self):
        rand = bytes.fromhex("11" * 16)
        autn = bytes.fromhex("22" * 16)
        pdu = nas5g.authentication_request(rand, autn, nas_ksi=0)
        self.assertEqual(pdu[:3], bytes.fromhex("7e0056"))
        self.assertEqual(pdu[3], 0x00)  # ngKSI octet
        self.assertEqual(pdu[4:7], bytes.fromhex("020000"))  # ABBA LV
        # RAND is a TV IE: IEI 0x21 then 16 octets, no length octet
        self.assertEqual(pdu[7], 0x21)
        self.assertEqual(pdu[8:24], rand)
        self.assertEqual(pdu[24:26], bytes.fromhex("2010"))  # AUTN TLV
        self.assertEqual(pdu[26:42], autn)
        self.assertEqual(len(pdu), 42)


class PduSessionSm(unittest.TestCase):
    def test_parses_ueransim_style_establishment_request(self):
        # 5GSM header (EPD, PSI, PTI, type), mandatory integrity rate
        # as a fixed 2-octet type-3 IE (no length octet), TV PDU
        # session type 0x91, TV SSC mode 0xA1, LV SM capability,
        # LV-E extended protocol configuration options.
        data = bytes.fromhex(
            "2e 05 01 c1"
            " 00 3f"
            " 91 21"
            " 28 02 0000"
            " 7b 0002 0000"
        )
        request = nas5g.parse_pdu_session_establishment_request(data)
        self.assertEqual(request.pdu_session_id, 5)
        self.assertEqual(request.pti, 1)
        self.assertEqual(request.pdu_session_type, 1)
        self.assertEqual(request.ssc_mode, 1)
        self.assertEqual(request.integrity_protection_max_data_rate, b"\x00\x3f")

        msg_type, body = nas5g.parse_nas_pdu(data)
        self.assertEqual(msg_type, nas5g.PDU_SESSION_ESTABLISHMENT_REQUEST)
        self.assertEqual(body, request)

    def test_establishment_accept_layout(self):
        accept = nas5g.pdu_session_establishment_accept(5, 1, "10.60.0.7")
        # 2e 05 01 c2 | 11 (SSC1/IPv4) | QoS rules LV-E: len 6,
        # rule id 1, len 3, create+default, precedence 255, QFI 9 |
        # session-AMBR LV: len 6, 1 Gbps unit 11 x2 | PDU address
        # 0x29 len 5 type+IPv4 | S-NSSAI 0x22 len 4 sst+sd
        self.assertEqual(
            accept.hex(),
            "2e0501c2"
            "11"
            "000601000330ff09"
            "06" "0b0001" "0b0001"
            "29" "05" "01" "0a3c0007"
            "22" "04" "01" "010203",
        )

    def test_establishment_reject_layout(self):
        # 5GSM cause is a single octet (UERANSIM IE5gSmCause reads one
        # octet); a leading filler octet is misparsed as an IEI and
        # crashes the peer ("Bad constructed NAS message", VM 2026-12-13).
        reject = nas5g.pdu_session_establishment_reject(5, 1, 111)
        self.assertEqual(reject.hex(), "2e0501c36f")

    def test_establishment_request_rejects_wrong_type(self):
        with self.assertRaises(nas5g.Nas5gError):
            nas5g.parse_pdu_session_establishment_request(
                bytes.fromhex("2e0501c211")
            )

    def test_parses_ul_nas_transport_wrapped_establishment_request(self):
        # UEs carry 5GSM inside UL NAS TRANSPORT (0x67): plain header
        # 7e 00 67, container type octet 0x01 (N1 SM), type-6 LV-E
        # payload container holding the plain 5GSM PDU, then optional
        # PDU session ID2 IE (0x12, PSI) and request type IE (0x81).
            sm = bytes([nas5g.FIVE_GSM_EPD]) + bytes.fromhex("0501c1" "003f" "91" "21" "28020000")
            transport = (
                bytes([0x7E, 0x00, 0x67, 0x01])
                + len(sm).to_bytes(2, "big")
                + sm
                + bytes([0x12, 0x05, 0x81])
            )
            container_type, payload, psi = nas5g.parse_ul_nas_transport(transport)
            self.assertEqual(container_type, nas5g.PAYLOAD_CONTAINER_N1_SM)
            self.assertEqual(payload, sm)
            self.assertEqual(psi, 5)

            msg_type, body = nas5g.parse_nas_pdu(transport)
            self.assertEqual(msg_type, nas5g.PDU_SESSION_ESTABLISHMENT_REQUEST)
            self.assertEqual(body.pdu_session_id, 5)
            self.assertEqual(body.pti, 1)
            self.assertEqual(body.pdu_session_type, 1)

    def test_protected_downlink_sm_uses_5gmm_outer_epd(self):
        # A protected 5GSM PDU still carries the 5GMM EPD in the
        # security header; the 5GSM EPD remains inside the ciphered
        # payload.
        plain = nas5g.pdu_session_establishment_accept(5, 1, "10.60.0.7")
        protected = nas5g.protect_downlink(
            plain,
            knas_int=bytes(range(16, 32)),
            knas_enc=bytes(range(16)),
            count=2,
        )
        self.assertEqual(protected[0], nas5g.FIVE_GMM_EPD)
        self.assertEqual(protected[1] & 0x0F, nas5g.SECURITY_HEADER_INTEGRITY_CIPHERED)
        self.assertEqual(protected[6], 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
