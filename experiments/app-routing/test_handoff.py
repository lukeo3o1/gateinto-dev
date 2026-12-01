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


if __name__ == "__main__":
    unittest.main()
