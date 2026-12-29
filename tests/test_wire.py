import threading
import unittest

from corelib.wire import Server


class ServerSendToTests(unittest.TestCase):
    def test_send_to_accepts_the_peer_repr_saved_in_amf_contexts(self):
        peer = ("172.30.0.1", 38412)

        class Connection:
            sent = None

            def send(self, pdu):
                self.sent = pdu

        connection = Connection()
        server = Server.__new__(Server)
        server._active_lock = threading.Lock()
        server._connections_by_peer = {repr(peer): connection}
        server.messages_out = 0

        self.assertTrue(server.send_to(repr(peer), b"paging"))
        self.assertEqual(connection.sent, b"paging")
        self.assertEqual(server.messages_out, 1)

    def test_send_to_accepts_the_socket_peer_tuple(self):
        peer = ("172.30.0.1", 38412)

        class Connection:
            sent = None

            def send(self, pdu):
                self.sent = pdu

        connection = Connection()
        server = Server.__new__(Server)
        server._active_lock = threading.Lock()
        server._connections_by_peer = {repr(peer): connection}
        server.messages_out = 0

        self.assertTrue(server.send_to(peer, b"paging"))
        self.assertEqual(connection.sent, b"paging")


if __name__ == "__main__":
    unittest.main()
