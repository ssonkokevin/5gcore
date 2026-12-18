"""PCF configuration parsing tests."""

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "pcf" / "src"))

import pcf_server  # noqa: E402


class TestPcfConfig(unittest.TestCase):
    def test_pcc_rule_flow_fields_map_from_config_names(self):
        config = json.loads((ROOT / "pcf" / "config" / "pcc_rules.json").read_text(encoding="utf-8"))
        engine = pcf_server.PCFEngine.__new__(pcf_server.PCFEngine)
        engine.pcc_rules = {}

        engine._load_pcc_rules(config["rules"])

        flow = engine.pcc_rules["default-internet"].flow_infos[0]
        self.assertEqual(flow.flow_description, "permit out ip from any to any")
        self.assertEqual(flow.flow_direction, "BOTH")
        self.assertEqual(flow.flow_id, 1)
        self.assertEqual(
            flow.packet_filter["packetFilterId"],
            "default-internet-filter",
        )

    def test_predefined_rule_flow_fields_map_from_config_names(self):
        config = json.loads(
            (ROOT / "pcf" / "config" / "predefined_rules.json").read_text(encoding="utf-8")
        )
        engine = pcf_server.PCFEngine.__new__(pcf_server.PCFEngine)
        engine.predefined_rules = {}

        engine._load_predefined_rules(config["predefinedRules"])

        self.assertTrue(engine.predefined_rules["predef-internet"].flow_infos)

    def test_condition_evaluation_with_real_profiles_does_not_raise(self):
        # Problem 36 regression: _evaluate_condition compared a
        # naive datetime.utcnow() against timezone-aware parsed
        # activation/deactivation times from the shipped
        # condition_profiles.json, raising TypeError and killing
        # the HTTP handler (SMF saw a dropped connection; via
        # SCP that surfaced as 502 on every sm-policy create).
        config = json.loads(
            (ROOT / "pcf" / "config" / "condition_profiles.json").read_text(
                encoding="utf-8"
            )
        )
        engine = pcf_server.PCFEngine.__new__(pcf_server.PCFEngine)
        engine.condition_profiles = {}
        engine._load_conditions(config["conds"])

        context = pcf_server.SmPolicyContextData(
            supi="imsi-001010000000191",
            access_type="3GPP_ACCESS",
            rat_type="NR",
        )
        for cond in engine.condition_profiles.values():
            self.assertIsInstance(
                engine._evaluate_condition(cond, context), bool
            )

        from datetime import datetime, timedelta, timezone

        now = datetime.now(timezone.utc)

        def _cond(**kwargs):
            return pcf_server.ConditionData(cond_id="test", **kwargs)

        future = _cond(
            activation_time=(now + timedelta(hours=1)).isoformat()
        )
        self.assertFalse(engine._evaluate_condition(future, context))
        active = _cond(
            activation_time=(now - timedelta(hours=1)).isoformat(),
            deactivation_time=(now + timedelta(hours=1)).isoformat(),
        )
        self.assertTrue(engine._evaluate_condition(active, context))
        expired = _cond(
            deactivation_time=(now - timedelta(hours=1)).isoformat()
        )
        self.assertFalse(engine._evaluate_condition(expired, context))


if __name__ == "__main__":
    unittest.main(verbosity=2)
