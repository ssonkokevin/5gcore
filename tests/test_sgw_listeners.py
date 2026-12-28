"""The SGW user-plane listeners must survive idle time and release their ports."""
import os
import socket
import sys
import time
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "mme", "src")))
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "sgw", "src")))

import sgw_server as sgw  # noqa: E402


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("0.0.0.0", 0))
        return s.getsockname()[1]


class GtuListeners(unittest.TestCase):

    def test_survive_idle_and_release_ports_on_stop(self):
        ports = (_free_port(), _free_port())
        fwd = sgw.GtuForwarder(ports[0], ports[1], "127.0.0.1", "127.0.0.1")
        fwd.start()
        time.sleep(0.6)  # longer than the socket timeout
        self.assertTrue(fwd._thread_s1u.is_alive())
        self.assertTrue(fwd._thread_s5s8u.is_alive())
        fwd.stop()
        self.assertFalse(fwd._thread_s1u.is_alive())
        self.assertFalse(fwd._thread_s5s8u.is_alive())
        sgw.GtuForwarder(*ports, "127.0.0.1", "127.0.0.1").stop()


if __name__ == "__main__":
    unittest.main()
