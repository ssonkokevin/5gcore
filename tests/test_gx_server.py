"""Unit tests for the PCF Gx Diameter server (pcf/src/gx_server.py).

python tests/test_gx_server.py
"""

import sys
import unittest
from unittest.mock import MagicMock
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for _p in (str(ROOT), str(ROOT / "pcf" / "src"), str(ROOT / "corelib")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from gx_server import (  # noqa: E402
    _build_cca, _pcc_rule_install_avp, _mscc_avp,
    GxServer, APP_GX, CMD_CCR, CMD_CER, CMD_CEA, CMD_DWR, CMD_DPA, CMD_DWA,
    AVP_CC_REQUEST_TYPE, AVP_CC_REQUEST_NUMBER,
    AVP_PCC_RULE_INSTALL, AVP_PCC_RULE_NAME, AVP_FLOW_DESCRIPTION,
    AVP_QOS_RULE, AVP_QOS_CLASS_IDENTIFIER,
    AVP_CC_RATING_GROUP, AVP_CC_SERVICE_IDENTIFIER,
    AVP_CC_MULTIPLE_SERVICE_INDICATOR, AVP_CC_GRANTED_SERVICE_UNIT,
    AVP_CC_VALIDITY_TIME,
    AVP_EVENT_TRIGGER,
    CCR_TYPE_INITIAL, CCR_TYPE_UPDATE, CCR_TYPE_TERMINATE,
    RESULT_SUCCESS, RESULT_UNABLE_TO_COMPLY,
    AVP_AUTH_APPLICATION_ID,
)
from corelib import diameter as d  # noqa: E402


class TestBuildCca(unittest.TestCase):
    def test_cca_echoes_hop_by_hop_and_end_to_end(self):
        req = d.Message(
            command_code=CMD_CCR, app_id=APP_GX,
            avps=[d.AVP_UTF8(d.AVP_SESSION_ID, "sess-1")],
            flags=d.FLAG_REQUEST | d.FLAG_PROXYABLE,
            hop_by_hop=0x12345678, end_to_end=0x9ABCDEF0,
        )
        cca = _build_cca(req, RESULT_SUCCESS, "pcf.core.local", "core.local")
        decoded = d.decode_message(cca)
        self.assertEqual(decoded.command_code, CMD_CCR)
        self.assertEqual(decoded.app_id, APP_GX)
        self.assertEqual(decoded.hop_by_hop, 0x12345678)
        self.assertEqual(decoded.end_to_end, 0x9ABCDEF0)
        self.assertFalse(decoded.flags & d.FLAG_REQUEST)

    def test_cca_contains_result_code_and_app_id(self):
        req = d.Message(
            command_code=CMD_CCR, app_id=APP_GX, avps=[], hop_by_hop=1, end_to_end=2,
        )
        cca = _build_cca(req, RESULT_SUCCESS, "pcf.core.local", "core.local")
        decoded = d.decode_message(cca)
        result = decoded.avp(d.AVP_RESULT_CODE)
        self.assertIsNotNone(result)
        self.assertEqual(result.as_uint32(), RESULT_SUCCESS)
        app = decoded.avp(AVP_AUTH_APPLICATION_ID)
        self.assertIsNotNone(app)
        self.assertEqual(app.as_uint32(), APP_GX)

    def test_cca_echoes_session_id(self):
        req = d.Message(
            command_code=CMD_CCR, app_id=APP_GX,
            avps=[d.AVP_UTF8(d.AVP_SESSION_ID, "sess-abc")],
            hop_by_hop=1, end_to_end=2,
        )
        cca = _build_cca(req, RESULT_SUCCESS, "pcf.core.local", "core.local")
        decoded = d.decode_message(cca)
        sid = decoded.avp(d.AVP_SESSION_ID)
        self.assertIsNotNone(sid)
        self.assertEqual(sid.as_string(), "sess-abc")


class TestPccRuleInstallAVP(unittest.TestCase):
    def test_pcc_rule_install_with_qos(self):
        avp = _pcc_rule_install_avp(
            rule_id="default-internet",
            flow_desc="permit out ip from any to any",
            flow_direction="BOTH",
            flow_id=1,
            qos_id="default-qos",
            five_qi=9,
            maxbr_ul="10000000",
            maxbr_dl="10000000",
            rating_group=100,
            service_identifier=1,
        )
        decoded = d.decode_avps(avp)
        codes = [a.code for a in decoded]
        self.assertIn(AVP_PCC_RULE_INSTALL, codes)

        # Find the grouped PCC-Rule-Install and decode its children
        pi = [a for a in decoded if a.code == AVP_PCC_RULE_INSTALL][0]
        children = pi.as_grouped()
        child_codes = [c.code for c in children]
        self.assertIn(AVP_PCC_RULE_NAME, child_codes)
        self.assertIn(AVP_QOS_RULE, child_codes)
        self.assertIn(AVP_CC_RATING_GROUP, child_codes)
        self.assertIn(AVP_CC_SERVICE_IDENTIFIER, child_codes)

        # Check flow description present
        flow_desc = [c for c in children if c.code == AVP_FLOW_DESCRIPTION or c.code == 1226]
        self.assertEqual(len(flow_desc), 1)
        self.assertEqual(flow_desc[0].as_string(), "permit out ip from any to any")

    def test_pcc_rule_install_minimal(self):
        avp = _pcc_rule_install_avp(
            rule_id="rule-1",
            flow_desc=None, flow_direction=None, flow_id=None,
            qos_id=None, five_qi=None, maxbr_ul=None, maxbr_dl=None,
            rating_group=None, service_identifier=None,
        )
        decoded = d.decode_avps(avp)
        self.assertEqual(len(decoded), 1)
        self.assertEqual(decoded[0].code, AVP_PCC_RULE_INSTALL)
        children = decoded[0].as_grouped()
        self.assertEqual(len(children), 1)  # only PCC-Rule-Name
        self.assertEqual(children[0].as_string(), "rule-1")


class TestMsccAVP(unittest.TestCase):
    def test_mscc_with_all_fields(self):
        avp = _mscc_avp(
            rating_group=200, service_identifier=5,
            granted_units=1000000, validity_time=300,
        )
        decoded = d.decode_avps(avp)
        self.assertEqual(len(decoded), 1)
        self.assertEqual(decoded[0].code, AVP_CC_MULTIPLE_SERVICE_INDICATOR)
        children = decoded[0].as_grouped()
        child_codes = [c.code for c in children]
        self.assertIn(AVP_CC_RATING_GROUP, child_codes)
        self.assertIn(AVP_CC_SERVICE_IDENTIFIER, child_codes)
        self.assertIn(AVP_CC_GRANTED_SERVICE_UNIT, child_codes)
        self.assertIn(AVP_CC_VALIDITY_TIME, child_codes)

    def test_mscc_minimal(self):
        avp = _mscc_avp(rating_group=100, service_identifier=None,
                        granted_units=0, validity_time=None)
        decoded = d.decode_avps(avp)
        children = decoded[0].as_grouped()
        child_codes = [c.code for c in children]
        self.assertIn(AVP_CC_RATING_GROUP, child_codes)
        self.assertNotIn(AVP_CC_VALIDITY_TIME, child_codes)


class TestGxServerHandlers(unittest.TestCase):
    def setUp(self):
        self.engine = MagicMock()
        self.engine.create_policy.return_value = (
            MagicMock(), "sm-pol-1"
        )
        self.server = GxServer(
            host="0.0.0.0", port=3870,
            engine=self.engine,
            origin_host="pcf.core.local",
            origin_realm="core.local",
        )

    def test_handle_cer(self):
        req = d.Message(
            command_code=CMD_CER, app_id=0, avps=[], hop_by_hop=1, end_to_end=2,
        )
        resp = self.server._handle_cer(req)
        decoded = d.decode_message(resp)
        self.assertEqual(decoded.command_code, CMD_CEA)
        self.assertEqual(decoded.app_id, APP_GX)
        result = decoded.avp(d.AVP_RESULT_CODE)
        self.assertIsNotNone(result)
        self.assertEqual(result.as_uint32(), RESULT_SUCCESS)

    def test_handle_dwr(self):
        req = d.Message(
            command_code=CMD_DWR, app_id=0, avps=[], hop_by_hop=1, end_to_end=2,
        )
        resp = self.server._handle_dwr(req)
        decoded = d.decode_message(resp)
        self.assertEqual(decoded.command_code, CMD_DWA)  # DWA == 280
        result = decoded.avp(d.AVP_RESULT_CODE)
        self.assertEqual(result.as_uint32(), RESULT_SUCCESS)

    def test_handle_unknown_command(self):
        req = d.Message(
            command_code=999, app_id=APP_GX, avps=[], hop_by_hop=1, end_to_end=2,
        )
        resp = self.server._handle(req)
        self.assertIsNotNone(resp)
        decoded = d.decode_message(resp)
        result = decoded.avp(d.AVP_RESULT_CODE)
        self.assertEqual(result.as_uint32(), RESULT_UNABLE_TO_COMPLY)

    def test_handle_ccr_unknown_type(self):
        req = d.Message(
            command_code=CMD_CCR, app_id=APP_GX,
            avps=[
                d.AVP_UTF8(d.AVP_SESSION_ID, "sess-1"),
                d.AVP_UTF8(d.AVP_USER_NAME, "imsi-001010000000191"),
                d.AVP_U32(AVP_CC_REQUEST_TYPE, 99, vendor_id=d.VENDOR_3GPP),
                d.AVP_U32(AVP_CC_REQUEST_NUMBER, 0, vendor_id=d.VENDOR_3GPP),
            ],
            hop_by_hop=1, end_to_end=2,
        )
        resp = self.server._handle_ccr(req)
        decoded = d.decode_message(resp)
        result = decoded.avp(d.AVP_RESULT_CODE)
        self.assertEqual(result.as_uint32(), RESULT_UNABLE_TO_COMPLY)

    def test_handle_ccr_initial_no_engine(self):
        server = GxServer(host="0.0.0.0", port=3870, engine=None,
                          origin_host="pcf.core.local", origin_realm="core.local")
        req = d.Message(
            command_code=CMD_CCR, app_id=APP_GX,
            avps=[
                d.AVP_UTF8(d.AVP_SESSION_ID, "sess-1"),
                d.AVP_UTF8(d.AVP_USER_NAME, "imsi-001010000000191"),
                d.AVP_U32(AVP_CC_REQUEST_TYPE, CCR_TYPE_INITIAL, vendor_id=d.VENDOR_3GPP),
                d.AVP_U32(AVP_CC_REQUEST_NUMBER, 0, vendor_id=d.VENDOR_3GPP),
            ],
            hop_by_hop=1, end_to_end=2,
        )
        resp = server._handle_ccr(req)
        decoded = d.decode_message(resp)
        result = decoded.avp(d.AVP_RESULT_CODE)
        self.assertEqual(result.as_uint32(), RESULT_SUCCESS)
        # Should contain MSCC with default rating group
        mscc = [a for a in decoded.avps if a.code == AVP_CC_MULTIPLE_SERVICE_INDICATOR]
        self.assertEqual(len(mscc), 1)
        children = mscc[0].as_grouped()
        rg = [c for c in children if c.code == AVP_CC_RATING_GROUP]
        self.assertEqual(len(rg), 1)
        self.assertEqual(rg[0].as_uint32(), 100)


class TestGxServerDispatch(unittest.TestCase):
    def setUp(self):
        self.server = GxServer(host="0.0.0.0", port=3870, engine=None,
                               origin_host="pcf.core.local", origin_realm="core.local")

    def test_dispatch_cer(self):
        req = d.Message(command_code=CMD_CER, app_id=0, avps=[], hop_by_hop=1, end_to_end=2)
        resp = self.server._handle(req)
        self.assertIsNotNone(resp)
        decoded = d.decode_message(resp)
        self.assertEqual(decoded.avp(d.AVP_RESULT_CODE).as_uint32(), RESULT_SUCCESS)

    def test_dispatch_dwr(self):
        req = d.Message(command_code=CMD_DWR, app_id=0, avps=[], hop_by_hop=1, end_to_end=2)
        resp = self.server._handle(req)
        self.assertIsNotNone(resp)
        decoded = d.decode_message(resp)
        self.assertEqual(decoded.command_code, CMD_DWA)

    def test_dispatch_dpa_returns_none(self):
        req = d.Message(command_code=CMD_DPA, app_id=0, avps=[], hop_by_hop=1, end_to_end=2)
        resp = self.server._handle(req)
        self.assertIsNone(resp)


if __name__ == "__main__":
    unittest.main(verbosity=2)
