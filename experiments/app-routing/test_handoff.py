import asyncio
import socket
import unittest

import handoff

WHOAMI = """
GROUP INFORMATION
-----------------

Group Name                             Type             SID          Attributes
====================================== ================ ============ ==================================================
Everyone                               Well-known group S-1-1-0      Mandatory group, Enabled by default, Enabled group
BUILTIN\\Users                          Alias            S-1-5-32-545 Mandatory group, Enabled by default, Enabled group
Mandatory Label\\Medium Mandatory Level Label            S-1-16-8192
"""


class FramingTest(unittest.TestCase):
    def test_round_trip(self):
        blob = bytes(range(256)) * 3
        self.assertEqual(handoff.unpack(handoff.pack(blob)), blob)

    def test_incomplete_or_foreign_data_is_none(self):
        framed = handoff.pack(b"abcdef")
        for data in (b"", framed[:3], framed[:-1], b"XXXX" + framed[4:], framed + b"x"):
            with self.subTest(data=data):
                self.assertIsNone(handoff.unpack(data))

    def test_empty_blob(self):
        self.assertEqual(handoff.unpack(handoff.pack(b"")), b"")


class IntegrityTest(unittest.TestCase):
    def test_reads_label(self):
        self.assertEqual(handoff.integrity_level(WHOAMI), "Medium")
        self.assertEqual(handoff.integrity_level(WHOAMI.replace("Medium", "High")), "High")
        self.assertEqual(handoff.integrity_level("Mandatory Label\\System Mandatory Level Label S-1-16-16384"), "System")

    def test_missing_label(self):
        self.assertIsNone(handoff.integrity_level("no label here"))


class ExchangeTest(unittest.TestCase):
    def setUp(self):
        self.local, self.peer = socket.socketpair()
        self.addCleanup(self.local.close)
        self.addCleanup(self.peer.close)

    def run_async(self, state):
        self.local.setblocking(False)
        loop = asyncio.new_event_loop()
        try:
            loop.run_until_complete(asyncio.wait_for(handoff.exchange(loop, self.local, state), 2))
        finally:
            loop.close()

    def test_async_exchange_answers_pong(self):
        state = handoff.Exchange()
        self.peer.sendall(b"ping")
        self.run_async(state)
        self.assertEqual(self.peer.recv(4), b"pong")
        self.assertEqual(state.stage, "done")

    def test_async_failure_keeps_bytes_and_stage(self):
        state = handoff.Exchange()
        self.peer.sendall(b"pi")
        self.peer.shutdown(socket.SHUT_WR)
        with self.assertRaises(ConnectionError):
            self.run_async(state)
        self.assertEqual(bytes(state.received), b"pi")
        self.assertEqual(state.stage, "recv")

    def test_blocking_continues_from_bytes_already_read(self):
        state = handoff.Exchange()
        state.received += b"pi"
        self.peer.sendall(b"ng")
        handoff.exchange_blocking(self.local, 2, state)
        self.assertEqual(self.peer.recv(4), b"pong")
        self.assertEqual(state.stage, "done")

    def test_unexpected_data_fails_at_verify(self):
        state = handoff.Exchange()
        self.peer.sendall(b"pang")
        with self.assertRaises(ValueError):
            handoff.exchange_blocking(self.local, 2, state)
        self.assertEqual(state.stage, "verify")


if __name__ == "__main__":
    unittest.main()
