"""AUSF 5G-AKA challenge and confirmation tests."""

import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "ausf" / "src"))
sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient  # noqa: E402

import ausf_server as ausf  # noqa: E402
from corelib.milenage import hxres_star, kseaf  # noqa: E402


SUPI = "imsi-001010000000001"
SNN = "5G:mnc020.mcc641.3gppnetwork.org"
RAND = bytes.fromhex("23553cbe9637a89d218ae64dae47bf35")
XRES_STAR = bytes.fromhex("00112233445566778899aabbccddeeff")
AUTN = bytes.fromhex("ffeeddccbbaa99887766554433221100")
KAUSF = bytes.fromhex("11" * 32)


def udm_vector():
    return {
        "auth_type": "5G_AKA",
        "auth_vectors": [{
            "rand": RAND.hex().upper(),
            "xres_star": XRES_STAR.hex().upper(),
            "autn": AUTN.hex().upper(),
            "kausf": KAUSF.hex().upper(),
        }],
    }


class AusfAuthentication(unittest.TestCase):
    def setUp(self):
        with ausf._context_lock:
            ausf._contexts.clear()
        self.nf_start = mock.patch.object(ausf.nf, "start")
        self.nf_stop = mock.patch.object(ausf.nf, "stop")
        self.nf_start.start()
        self.nf_stop.start()
        self.addCleanup(self.nf_start.stop)
        self.addCleanup(self.nf_stop.stop)
        # The AUSF derives its authorized serving network from
        # PLMN_MCC/PLMN_MNC env (lab default 001/010); authorize the
        # SNN these tests exercise.
        self.snn = mock.patch.object(ausf, "SERVING_NETWORK_NAME", SNN)
        self.snn.start()
        self.addCleanup(self.snn.stop)
        self.client = TestClient(ausf.app)
        self.client.__enter__()
        self.addCleanup(self.client.__exit__, None, None, None)

    def _start(self, identity=SUPI):
        return self.client.post(
            "/nausf-auth/v1/ue-authentications",
            json={
                "supi_or_suci": identity,
                "serving_network_name": SNN,
            },
        )

    def test_challenge_returns_rand_autn_and_standard_hxres_star(self):
        with mock.patch.object(ausf, "request_json", return_value=(200, udm_vector())) as request:
            response = self._start()

        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["rand"], RAND.hex().upper())
        self.assertEqual(body["autn"], AUTN.hex().upper())
        self.assertEqual(
            body["hxres_star"],
            hxres_star(RAND, XRES_STAR).hex().upper(),
        )
        self.assertIn(f"/nudm-ueau/v1/{SUPI}/security-information/generate-auth-data",
                      request.call_args.args[1])

    def test_confirmation_returns_kseaf_once(self):
        with mock.patch.object(ausf, "request_json", return_value=(200, udm_vector())):
            challenge = self._start().json()
        url = (
            f"/nausf-auth/v1/ue-authentications/{challenge['auth_context_id']}"
            "/5g-aka-confirmation"
        )

        confirmed = self.client.put(url, json={"res_star": XRES_STAR.hex()})
        replayed = self.client.put(url, json={"res_star": XRES_STAR.hex()})

        self.assertEqual(confirmed.status_code, 200, confirmed.text)
        self.assertEqual(confirmed.json(), {
            "supi": SUPI,
            "kseaf": kseaf(KAUSF, SNN).hex().upper(),
        })
        self.assertEqual(replayed.status_code, 404)

    def test_mismatch_consumes_context_without_releasing_kseaf(self):
        with mock.patch.object(ausf, "request_json", return_value=(200, udm_vector())):
            challenge = self._start().json()
        url = (
            f"/nausf-auth/v1/ue-authentications/{challenge['auth_context_id']}"
            "/5g-aka-confirmation"
        )

        response = self.client.put(url, json={"res_star": "00" * 16})

        self.assertEqual(response.status_code, 403)
        self.assertNotIn("kseaf", response.text.lower())
        self.assertEqual(self.client.put(url, json={"res_star": XRES_STAR.hex()}).status_code, 404)

    def test_suci_is_deconcealed_before_authentication_data_request(self):
        def fake_request(_method, url, payload=None, **_kwargs):
            if url.endswith("/nudm-ueid/v1/deconceal"):
                return 200, {"supi": SUPI}
            return 200, udm_vector()

        with mock.patch.object(ausf, "request_json", side_effect=fake_request) as request:
            response = self._start("suci-0-001-01-0000-0-0-001010123456789")

        self.assertEqual(response.status_code, 200, response.text)
        self.assertIn(f"/nudm-ueau/v1/{SUPI}/security-information/generate-auth-data",
                      request.call_args.args[1])

    def test_malformed_vector_is_rejected_and_context_is_removed(self):
        with mock.patch.object(
            ausf, "request_json", return_value=(200, {"auth_type": "5G_AKA", "auth_vectors": []})
        ):
            response = self._start()

        self.assertEqual(response.status_code, 502)
        with ausf._context_lock:
            self.assertEqual(ausf._contexts, {})

    def test_rejects_an_unauthorized_serving_network(self):
        response = self.client.post(
            "/nausf-auth/v1/ue-authentications",
            json={
                "supi_or_suci": SUPI,
                "serving_network_name": "5G:mnc001.mcc001.3gppnetwork.org",
            },
        )

        self.assertEqual(response.status_code, 403)


if __name__ == "__main__":
    unittest.main(verbosity=2)
