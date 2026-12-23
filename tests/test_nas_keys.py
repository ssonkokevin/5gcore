"""TS 33.401 A.7 NAS key derivation used by the MME."""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "mme" / "src"))

from corelib.milenage import kdf  # noqa: E402
from eps_nas import derive_nas_keys  # noqa: E402


class NasKeyDerivationTest(unittest.TestCase):
    def test_matches_ts33401_a7(self):
        kasme = bytes.fromhex("00112233445566778899aabbccddeeff" * 2)
        enc, int_key = derive_nas_keys(kasme)
        self.assertEqual(len(enc), 16)
        self.assertEqual(len(int_key), 16)
        self.assertNotEqual(enc, int_key)
        self.assertEqual(enc, kdf(kasme, 0x15, b"\x01", b"\x02")[16:])
        self.assertEqual(int_key, kdf(kasme, 0x15, b"\x02", b"\x02")[16:])

    def test_deterministic(self):
        kasme = bytes(range(32))
        self.assertEqual(derive_nas_keys(kasme), derive_nas_keys(kasme))


if __name__ == "__main__":
    unittest.main(verbosity=2)