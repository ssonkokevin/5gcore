"""NGAP APER codec and NG Setup procedure tests."""

import sys
import unittest
from pathlib import Path

from pycrate_asn1dir.NGAP import NGAP_IEs, NGAP_PDU_Descriptions

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from lib.codecs import ngap  # noqa: E402


NG_SETUP_REQUEST = bytes.fromhex(
    "00150025000003001b00080000f11000048d140066000d00000000010000f110"
    "000000080015400140"
)

INITIAL_UE_MESSAGE = bytes.fromhex(
    "000f403900000400550002000100260014137e004171000d0100f110f0ff00001032547698"
    "0079000f4000f110000000001000f110000001005a400118"
)


class NGSetup(unittest.TestCase):
    def test_plmn_identity_encodes_two_and_three_digit_mncs(self):
        self.assertEqual(ngap.plmn_identity("001", "01"), b"\x00\xf1\x10")
        self.assertEqual(ngap.plmn_identity("641", "020"), b"\x46\x01\x20")

    def test_request_is_decoded_and_returns_the_required_response_ies(self):
        config = ngap.NGSetupConfig(plmn=b"\x00\xf1\x10")
        response = ngap.parse(ngap.handle_ng_setup_request(NG_SETUP_REQUEST, config))

        self.assertEqual(response.kind, ngap.SUCCESSFUL)
        self.assertEqual(response.procedure, ngap.PROC_NG_SETUP)
        self.assertEqual(response.name, "NGSetupResponse")
        self.assertEqual(response.ie("AMFName"), "hamiltel-amf")
        self.assertEqual(response.ie("RelativeAMFCapacity"), 255)
        self.assertEqual(response.ie("ServedGUAMIList")[0]["gUAMI"], {
            "pLMNIdentity": b"\x00\xf1\x10",
            "aMFRegionID": (1, 8),
            "aMFSetID": (1, 10),
            "aMFPointer": (0, 6),
        })
        self.assertEqual(response.ie("PLMNSupportList")[0]["sliceSupportList"], [
            {"s-NSSAI": {"sST": b"\x01"}},
        ])

    def test_unsupported_plmn_returns_ng_setup_failure(self):
        config = ngap.NGSetupConfig(plmn=b"\x46\x01\x20")
        response = ngap.parse(ngap.handle_ng_setup_request(NG_SETUP_REQUEST, config))

        self.assertEqual(response.kind, ngap.UNSUCCESSFUL)
        self.assertEqual(response.name, "NGSetupFailure")
        self.assertEqual(response.ie("Cause"), ("misc", "unknown-PLMN-or-SNPN"))

    def test_malformed_input_and_invalid_configuration_fail_explicitly(self):
        with self.assertRaises(ngap.NgapError):
            ngap.parse(b"")
        with self.assertRaises(ngap.NgapError):
            ngap.NGSetupConfig(plmn=b"\x00\x01")
        with self.assertRaises(ngap.NgapError):
            ngap.plmn_identity("01", "01")


class InitialUEMessage(unittest.TestCase):
    def test_extracts_ran_ue_id_and_nas_pdu(self):
        message = ngap.parse_initial_ue_message(INITIAL_UE_MESSAGE)

        self.assertEqual(message.ran_ue_ngap_id, 1)
        self.assertEqual(
            message.nas_pdu,
            bytes.fromhex("7e004171000d0100f110f0ff00001032547698"),
        )
        self.assertEqual(message.user_location[0], "userLocationInformationNR")

    def test_rejects_a_different_ngap_procedure(self):
        with self.assertRaises(ngap.NgapError):
            ngap.parse_initial_ue_message(NG_SETUP_REQUEST)


class NAStransport(unittest.TestCase):
    def test_downlink_nas_transport_round_trips_required_ies(self):
        nas_pdu = bytes.fromhex("7e0056")
        encoded = ngap.downlink_nas_transport(0x1234, 0x5678, nas_pdu)
        decoded = ngap.parse(encoded)

        self.assertEqual(decoded.procedure, ngap.PROC_DOWNLINK_NAS_TRANSPORT)
        self.assertEqual(decoded.name, "DownlinkNASTransport")
        self.assertEqual(decoded.ie("AMF-UE-NGAP-ID"), 0x1234)
        self.assertEqual(decoded.ie("RAN-UE-NGAP-ID"), 0x5678)
        self.assertEqual(decoded.ie("NAS-PDU"), nas_pdu)

    def test_uplink_nas_transport_extracts_ids_and_payload(self):
        pdu = NGAP_PDU_Descriptions.NGAP_PDU
        pdu.set_val(("initiatingMessage", {
            "procedureCode": ngap.PROC_UPLINK_NAS_TRANSPORT,
            "criticality": "ignore",
            "value": ("UplinkNASTransport", {"protocolIEs": [
                {"id": 10, "criticality": "reject", "value": ("AMF-UE-NGAP-ID", 0x1234)},
                {"id": 85, "criticality": "reject", "value": ("RAN-UE-NGAP-ID", 0x5678)},
                {"id": 38, "criticality": "reject", "value": ("NAS-PDU", b"\x7e\x00\x57")},
                {"id": 121, "criticality": "ignore", "value": (
                    "UserLocationInformation",
                    ("userLocationInformationNR", {
                        "nR-CGI": {
                            "pLMNIdentity": b"\x00\xf1\x10",
                            "nRCellIdentity": (1, 36),
                        },
                        "tAI": {
                            "pLMNIdentity": b"\x00\xf1\x10",
                            "tAC": b"\x00\x00\x01",
                        },
                    }),
                )},
            ]}),
        }))

        uplink = ngap.parse_uplink_nas_transport(pdu.to_aper())

        self.assertEqual(uplink.amf_ue_ngap_id, 0x1234)
        self.assertEqual(uplink.ran_ue_ngap_id, 0x5678)
        self.assertEqual(uplink.nas_pdu, b"\x7e\x00\x57")



class PduSessionResourceSetup(unittest.TestCase):
    def test_request_carries_nas_pdu_and_cn_tunnel(self):
        nas_pdu = bytes.fromhex("ee0501c211")
        encoded = ngap.pdu_session_resource_setup_request(
            41, 1, 5, nas_pdu, "10.99.0.1", 0x1234,
        )
        decoded = ngap.parse(encoded)

        self.assertEqual(decoded.kind, ngap.INITIATING)
        self.assertEqual(decoded.procedure, ngap.PROC_PDU_SESSION_RESOURCE_SETUP)
        self.assertEqual(decoded.name, "PDUSessionResourceSetupRequest")
        self.assertEqual(decoded.ie("AMF-UE-NGAP-ID"), 41)
        self.assertEqual(decoded.ie("RAN-UE-NGAP-ID"), 1)

        items = decoded.ie("PDUSessionResourceSetupListSUReq")
        self.assertEqual(len(items), 1)
        item = items[0]
        self.assertEqual(item["pDUSessionID"], 5)
        self.assertEqual(item["pDUSessionNAS-PDU"], nas_pdu)
        self.assertEqual(item["s-NSSAI"], {"sST": b"\x01", "sD": b"\x01\x02\x03"})

        transfer = item["pDUSessionResourceSetupRequestTransfer"]
        transfer_ies = transfer[1]["protocolIEs"] if isinstance(transfer, tuple) else transfer["protocolIEs"]
        by_id = {ie["id"]: ie["value"] for ie in transfer_ies}
        self.assertEqual(sorted(by_id), [130, 134, 136, 139])
        self.assertEqual(by_id[134], ("PDUSessionType", "ipv4"))
        tunnel = by_id[139][1][1]
        self.assertEqual(tunnel["transportLayerAddress"], (0x0A630001, 32))
        self.assertEqual(tunnel["gTP-TEID"], b"\x00\x00\x12\x34")
        qos_item = by_id[136][1][0]
        self.assertEqual(qos_item["qosFlowIdentifier"], 9)
        params = qos_item["qosFlowLevelQosParameters"]
        self.assertEqual(params["qosCharacteristics"], ("nonDynamic5QI", {"fiveQI": 9}))

    def test_response_extracts_dl_tunnel_and_qfis(self):
        transfer = NGAP_IEs.PDUSessionResourceSetupResponseTransfer
        transfer.reset_val()
        transfer.set_val({"dLQosFlowPerTNLInformation": {
            "uPTransportLayerInformation": ("gTPTunnel", {
                "transportLayerAddress": (0x0A010101, 32),
                "gTP-TEID": b"\x00\x00\x30\x39",
            }),
            "associatedQosFlowList": [{"qosFlowIdentifier": 9}],
        }})
        pdu = NGAP_PDU_Descriptions.NGAP_PDU
        pdu.set_val(("successfulOutcome", {
            "procedureCode": ngap.PROC_PDU_SESSION_RESOURCE_SETUP,
            "criticality": "reject",
            "value": ("PDUSessionResourceSetupResponse", {"protocolIEs": [
                {"id": 10, "criticality": "reject", "value": ("AMF-UE-NGAP-ID", 41)},
                {"id": 85, "criticality": "reject", "value": ("RAN-UE-NGAP-ID", 1)},
                {"id": 75, "criticality": "ignore", "value": (
                    "PDUSessionResourceSetupListSURes",
                    [{
                        "pDUSessionID": 5,
                        "pDUSessionResourceSetupResponseTransfer": transfer.to_aper(),
                    }],
                )},
            ]}),
        }))

        response = ngap.parse_pdu_session_resource_setup_response(pdu.to_aper())

        self.assertEqual(response.amf_ue_ngap_id, 41)
        self.assertEqual(response.ran_ue_ngap_id, 1)
        self.assertEqual(response.failed_session_ids, ())
        self.assertEqual(len(response.results), 1)
        result = response.results[0]
        self.assertEqual(result.pdu_session_id, 5)
        self.assertEqual(result.dl_ipv4, "10.1.1.1")
        self.assertEqual(result.dl_teid, 0x3039)
        self.assertEqual(result.qfis, (9,))


class InitialContextSetup(unittest.TestCase):
    def test_request_round_trips_with_ids_and_ambr(self):
        encoded = ngap.initial_context_setup_request(41, 1)
        decoded = ngap.parse(encoded)

        self.assertEqual(decoded.kind, ngap.INITIATING)
        self.assertEqual(decoded.procedure, ngap.PROC_INITIAL_CONTEXT_SETUP)
        self.assertEqual(decoded.procedure, 14)
        self.assertEqual(decoded.name, "InitialContextSetupRequest")
        self.assertEqual(decoded.ie("AMF-UE-NGAP-ID"), 41)
        self.assertEqual(decoded.ie("RAN-UE-NGAP-ID"), 1)
        self.assertEqual(
            decoded.ie("UEAggregateMaximumBitRate"),
            {
                "uEAggregateMaximumBitRateDL": 1_000_000_000,
                "uEAggregateMaximumBitRateUL": 1_000_000_000,
            },
        )

    def test_request_rejects_out_of_range_ids(self):
        with self.assertRaises(ngap.NgapError):
            ngap.initial_context_setup_request(-1, 1)
        with self.assertRaises(ngap.NgapError):
            ngap.initial_context_setup_request(1, 1 << 32)


class UeContextRelease(unittest.TestCase):
    def test_release_request_roundtrip(self):
        encoded = ngap.ue_context_release_request(41, 1)

        message = ngap.parse(encoded)
        self.assertEqual(message.kind, ngap.INITIATING)
        self.assertEqual(message.procedure, ngap.PROC_UE_CONTEXT_RELEASE_REQUEST)
        self.assertEqual(message.procedure, 42)
        self.assertEqual(message.name, "UEContextReleaseRequest")

        parsed = ngap.parse_ue_context_release_request(encoded)
        self.assertEqual(parsed.amf_ue_ngap_id, 41)
        self.assertEqual(parsed.ran_ue_ngap_id, 1)
        self.assertEqual(parsed.cause, ("radioNetwork", "user-inactivity"))
        self.assertEqual(parsed.pdu_session_ids, ())

        cause_ies = [ie for ie in message.ies if ie[2] == "Cause"]
        self.assertEqual(len(cause_ies), 1)
        self.assertEqual(cause_ies[0][0], 15)

    def test_release_request_matches_ueransim_shape(self):
        # UERANSIM gNB (NgapTask::sendContextRelease) adds the optional
        # PDUSessionResourceListCxtRelReq IE (133) when the UE has sessions
        # and Cause IE (15) radioNetwork/radio-connection-with-ue-lost.
        encoded = ngap.ue_context_release_request(
            41, 1,
            cause=("radioNetwork", "radio-connection-with-ue-lost"),
            pdu_session_ids=(1,),
        )

        message = ngap.parse(encoded)
        session_ies = [ie for ie in message.ies
                       if ie[2] == "PDUSessionResourceListCxtRelReq"]
        self.assertEqual(len(session_ies), 1)
        self.assertEqual(session_ies[0][0], 133)

        parsed = ngap.parse_ue_context_release_request(encoded)
        self.assertEqual(parsed.amf_ue_ngap_id, 41)
        self.assertEqual(parsed.ran_ue_ngap_id, 1)
        self.assertEqual(
            parsed.cause, ("radioNetwork", "radio-connection-with-ue-lost"))
        self.assertEqual(parsed.pdu_session_ids, (1,))

    def test_release_request_without_ran_id(self):
        parsed = ngap.parse_ue_context_release_request(
            ngap.ue_context_release_request(41)
        )
        self.assertEqual(parsed.amf_ue_ngap_id, 41)
        self.assertIsNone(parsed.ran_ue_ngap_id)

    def test_release_parser_rejects_other_procedures(self):
        with self.assertRaises(ngap.NgapError):
            ngap.parse_ue_context_release_request(NG_SETUP_REQUEST)


class Paging(unittest.TestCase):
    def test_initial_context_setup_response_encodes_ids(self):
        message = ngap.parse(ngap.initial_context_setup_response(41, 7))
        self.assertEqual(message.name, "InitialContextSetupResponse")
        self.assertEqual(message.ie("AMF-UE-NGAP-ID"), 41)
        self.assertEqual(message.ie("RAN-UE-NGAP-ID"), 7)

    def test_paging_contains_the_ue_s_tmsi_and_tai(self):
        guti = bytes.fromhex("f200011001000001020304")
        message = ngap.parse(ngap.paging(guti, ngap.plmn_identity("001", "010")))
        self.assertEqual((message.kind, message.procedure, message.name),
                         (ngap.INITIATING, ngap.PROC_PAGING, "Paging"))
        identity = message.ie("UEPagingIdentity")
        self.assertEqual(identity[0], "fiveG-S-TMSI")
        self.assertEqual(identity[1]["fiveG-TMSI"], guti[-4:])
        self.assertEqual(message.ie("TAIListForPaging")[0]["tAI"]["tAC"],
                         b"\x00\x00\x01")


if __name__ == "__main__":
    unittest.main(verbosity=2)
