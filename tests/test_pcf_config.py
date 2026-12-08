"""PCF configuration parsing tests."""

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
