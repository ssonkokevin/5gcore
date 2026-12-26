"""End-to-end PCRF (Gx) interop test: the PGW's Gx client exchanges CCR-I/CCA
with the PCF's Gx server and receives the policy decision (PCC rules, charging
rating group) over the wire.

This closes the gap that the PGW Gx client and the PCF Gx server were only
tested independently (test_gx_server builds CCA AVPs; nothing exercised the
client->server->client path).

    python -m pytest tests/test_gx_interop.py
"""

import asyncio
import socket
import sys
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for _p in (str(ROOT), str(ROOT / "pcf" / "src"), str(ROOT / "pgw" / "src"),
           str(ROOT / "mme" / "src")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import pgw_server as pgw  # noqa: E402
from gx_server import GxServer  # noqa: E402
import pcf_server as pc  # noqa: E402


class _StubEngine:
    """Minimal PCF engine returning one PCC rule + one charging decision."""

    def create_policy(self, context):
        chg = pc.ChargingData(
            chg_id="chg-1",
            metering_method=pc.MeteringMethod.VOLUME,
            offline=False,
            online=True,
            rating_group=200,
            service_id=1,
        )
        qos = pc.QosData(qos_id="qos-1", five_qi=9,
                        maxbr_ul="100000", maxbr_dl="100000")
        rule = pc.PccRule(pcc_rule_id="rule-1", precedence=100,
                          ref_qos_data=["qos-1"], ref_chg_data=["chg-1"])
        decision = pc.SmPolicyDecision(
            pcc_rules={"rule-1": rule},
            qos_decs={"qos-1": qos},
            chg_decs={"chg-1": chg},
        )
        return decision, "sm-pol-interop"


def _free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class PgwPcfGxInteropTests(unittest.TestCase):
    def test_pgw_client_receives_policy_from_pcf_gx(self):
        port = _free_port()
        loop = asyncio.new_event_loop()
        server = GxServer(host="127.0.0.1", port=port, engine=_StubEngine(),
                          origin_host="pcf.core.local",
                          origin_realm="core.local")

        def run_server():
            asyncio.set_event_loop(loop)
            loop.run_until_complete(server.start())
            loop.run_forever()

        threading.Thread(target=run_server, daemon=True).start()

        # Wait for the Gx server to accept connections.
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", port), 0.2).close()
                break
            except OSError:
                time.sleep(0.05)

        client = pgw.GxClient(host="127.0.0.1", port=port,
                              origin_host="pgw.core.local",
                              origin_realm="core.local", timeout=5.0)
        client.start()
        for _ in range(100):
            if client.connected:
                break
            time.sleep(0.05)
        self.assertTrue(client.connected, "PGW Gx client did not connect to PCF")

        decision = client.send_ccr_initial(
            imsi="001010000000192", session_id="gx-interop-1",
            rat_type="LTE", access_type="3GPP_ACCESS",
        )
        self.assertIsNotNone(decision, "PGW received no CCA from PCF")
        self.assertEqual(decision["result_code"], 2001)  # RESULT_SUCCESS
        names = [r.get("pcc_rule_name") for r in decision["pcc_rules"]]
        self.assertIn("rule-1", names,
                      "PCF policy did not reach the PGW over Gx")

        # Stop the server loop and the client (daemon threads; process exits).
        client.connected = False
        try:
            loop.call_soon_threadsafe(loop.stop)
        except Exception:
            pass


if __name__ == "__main__":
    unittest.main()