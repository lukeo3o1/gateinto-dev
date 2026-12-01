import json
import unittest

import netlog

CONSTANTS = {
    "logEventTypes": {
        "HOST_RESOLVER_MANAGER_REQUEST": 1,
        "TCP_CONNECT": 3,
        "URL_REQUEST_START_JOB": 4,
        "DNS_CONFIG_CHANGED": 5,
        "HOST_RESOLVER_DNS_TASK": 6,
    },
    "logEventPhase": {"PHASE_BEGIN": 1, "PHASE_END": 2, "PHASE_NONE": 0},
}


def event(source, etype, params, phase=0):
    return {"params": params, "phase": phase, "source": {"id": source, "type": 1}, "time": "1", "type": etype}


def log(events, closed=False):
    lines = ['{"constants": ' + json.dumps(CONSTANTS) + ",", '"events": [']
    lines += [json.dumps(e) + "," for e in events]
    if closed:
        lines[-1] = lines[-1].rstrip(",")
        lines.append("]}")
    return "\n".join(lines) + "\n"


FOLLOWS = [
    event(10, 1, {"host": "http://www.example.com:80", "secure_dns_policy": 0}, 1),
    event(10, 1, {"results": {"ip_endpoints": [{"endpoint_address": "198.18.0.7", "endpoint_port": 80}]}}, 2),
    event(11, 3, {"address": "198.18.0.7:80"}, 1),
    event(13, 5, {"new_config": {"nameservers": ["168.63.129.16:53"], "unhandled_options": True}}),
    event(14, 1, {"host": "other.example:443"}, 1),
    event(14, 1, {"address_list": ["93.184.215.14:443"]}, 2),
]

BYPASSES = [
    event(20, 1, {"host": "www.example.com:80"}, 1),
    event(20, 1, {"address_list": ["93.184.215.14:80", "[2606:2800:21f:cb07:6820:80da:af6b:8b2c]:80"]}, 2),
    event(21, 4, {"url": "https://dns.google/dns-query?dns=AAABAAAB", "method": "GET"}, 1),
    event(22, 6, {"secure": True, "reason": "secure mode"}, 1),
]


class SummarizeTest(unittest.TestCase):
    def test_fake_address_follows_nrpt(self):
        summary = netlog.summarize(log(FOLLOWS), "www.example.com")
        self.assertEqual(summary["addresses"], ["198.18.0.7"])
        self.assertEqual(summary["connect_addresses"], ["198.18.0.7"])
        self.assertFalse(summary["doh_used"])
        self.assertTrue(summary["dns_config"])
        self.assertIn({"type": "DNS_CONFIG_CHANGED", "key": "unhandled_options", "value": True}, summary["notes"])
        self.assertEqual(netlog.verdict(summary, "198.18.0.7"), "FOLLOWS_NRPT")

    def test_real_address_and_doh_bypass_nrpt(self):
        summary = netlog.summarize(log(BYPASSES, closed=True), "WWW.EXAMPLE.COM")
        self.assertEqual(summary["addresses"], ["2606:2800:21f:cb07:6820:80da:af6b:8b2c", "93.184.215.14"])
        self.assertTrue(summary["doh_used"])
        self.assertEqual(summary["doh_events"], ["HOST_RESOLVER_DNS_TASK", "URL_REQUEST_START_JOB"])
        self.assertEqual(netlog.verdict(summary, "198.18.0.7"), "BYPASSES_NRPT")

    def test_other_hosts_are_ignored(self):
        summary = netlog.summarize(log(FOLLOWS[4:]), "www.example.com")
        self.assertEqual(summary["addresses"], [])
        self.assertEqual(netlog.verdict(summary, "198.18.0.7"), "INCONCLUSIVE_NO_RESOLUTION")

    def test_truncated_and_garbage_lines_are_tolerated(self):
        text = log(FOLLOWS) + '{"params":{"host":"www.exa'
        summary = netlog.summarize(text, "www.example.com")
        self.assertEqual(summary["addresses"], ["198.18.0.7"])

    def test_empty_log(self):
        summary = netlog.summarize("", "www.example.com")
        self.assertEqual(summary["event_count"], 0)
        self.assertEqual(netlog.verdict(summary, "198.18.0.7"), "INCONCLUSIVE_NO_NETLOG")


class HostTest(unittest.TestCase):
    def test_host_of(self):
        for value in ("http://www.example.com:80", "https://WWW.example.com/", "www.example.com:443", "www.example.com"):
            with self.subTest(value=value):
                self.assertEqual(netlog.host_of(value), "www.example.com")


if __name__ == "__main__":
    unittest.main()
