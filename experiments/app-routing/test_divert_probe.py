import struct
import unittest

import divert_probe as probe


def ipv4_tcp(src, dst, sport, dport, flags, ihl=5, protocol=6, fragment=0):
    options = b"\x00" * ((ihl - 5) * 4)
    tcp = struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 5 << 4, flags, 65535, 0, 0)
    total = ihl * 4 + len(tcp)
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        (4 << 4) | ihl, 0, total, 1, fragment, 64, protocol, 0,
        bytes(map(int, src.split("."))), bytes(map(int, dst.split("."))),
    )
    return ip + options + tcp


class ParseTest(unittest.TestCase):
    def test_parses_syn(self):
        packet = probe.parse_ipv4_tcp(ipv4_tcp("10.1.0.4", "198.18.0.7", 50000, 443, 0x02))
        self.assertEqual(packet, {
            "src": "10.1.0.4", "dst": "198.18.0.7", "sport": 50000, "dport": 443, "flags": 0x02,
        })

    def test_honours_ip_options(self):
        packet = probe.parse_ipv4_tcp(ipv4_tcp("10.1.0.4", "198.18.0.7", 50000, 443, 0x12, ihl=6))
        self.assertEqual(packet["dport"], 443)
        self.assertEqual(packet["flags"], 0x12)

    def test_rejects_non_tcp_truncated_and_fragments(self):
        good = ipv4_tcp("10.1.0.4", "198.18.0.7", 50000, 443, 0x02)
        cases = {
            "udp": ipv4_tcp("10.1.0.4", "198.18.0.7", 50000, 443, 0x02, protocol=17),
            "truncated": good[:30],
            "ipv6": b"\x60" + good[1:],
            "later fragment": ipv4_tcp("10.1.0.4", "198.18.0.7", 50000, 443, 0x02, fragment=8),
            "empty": b"",
        }
        for label, data in cases.items():
            with self.subTest(label):
                self.assertIsNone(probe.parse_ipv4_tcp(data))

    def test_pure_syn_to_target(self):
        packets = [
            {"dst": "198.18.0.7", "dport": 443, "flags": 0x10},
            {"dst": "198.18.0.8", "dport": 443, "flags": 0x02},
            {"dst": "198.18.0.7", "dport": 80, "flags": 0x02},
        ]
        self.assertFalse(any(probe.is_syn_to(p, "198.18.0.7", 443) for p in packets))
        self.assertTrue(probe.is_syn_to({"dst": "198.18.0.7", "dport": 443, "flags": 0x02}, "198.18.0.7", 443))
        self.assertFalse(probe.is_syn_to({"dst": "198.18.0.7", "dport": 443, "flags": 0x12}, "198.18.0.7", 443))

    def test_filter_targets_address(self):
        self.assertEqual(
            probe.capture_filter("198.18.0.7"),
            "outbound and !loopback and ip and tcp and ip.DstAddr == 198.18.0.7",
        )


if __name__ == "__main__":
    unittest.main()
