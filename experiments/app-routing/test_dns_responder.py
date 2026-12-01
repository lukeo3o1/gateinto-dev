import struct
import unittest

import dns_responder as dns

NAMES = {"www.example.com"}
FAKE = "198.18.0.7"


def encode_name(name):
    out = b""
    for label in name.rstrip(".").split("."):
        out += bytes([len(label)]) + label.encode("ascii")
    return out + b"\x00"


def query(name, qtype, qid=0x1234, flags=0x0100, qdcount=1, arcount=0, qclass=1, extra=b""):
    header = struct.pack("!HHHHHH", qid, flags, qdcount, 0, 0, arcount)
    return header + encode_name(name) + struct.pack("!HH", qtype, qclass) + extra


def header(response):
    return struct.unpack("!HHHHHH", response[:12])


def skip_name(data, offset):
    while True:
        length = data[offset]
        if length & 0xC0 == 0xC0:
            return offset + 2
        offset += 1
        if length == 0:
            return offset
        offset += length


def records(response, count, offset):
    out = []
    for _ in range(count):
        offset = skip_name(response, offset)
        rtype, rclass, ttl, rdlength = struct.unpack("!HHIH", response[offset:offset + 10])
        offset += 10
        out.append((rtype, rclass, ttl, response[offset:offset + rdlength]))
        offset += rdlength
    return out, offset


def sections(response):
    _, _, qdcount, ancount, nscount, arcount = header(response)
    offset = 12
    for _ in range(qdcount):
        offset = skip_name(response, offset) + 4
    answers, offset = records(response, ancount, offset)
    authority, offset = records(response, nscount, offset)
    return answers, authority


class ParseQueryTest(unittest.TestCase):
    def test_parses_name_type_and_class(self):
        parsed = dns.parse_query(query("WWW.Example.COM.", 1))
        self.assertEqual(parsed.qid, 0x1234)
        self.assertEqual(parsed.name, "www.example.com")
        self.assertEqual(parsed.qtype, 1)
        self.assertEqual(parsed.qclass, 1)

    def test_accepts_edns_additional_record(self):
        opt = b"\x00" + struct.pack("!HHIH", 41, 1232, 0, 0)
        self.assertIsNotNone(dns.parse_query(query("www.example.com", 1, arcount=1, extra=opt)))

    def test_rejects_malformed(self):
        good = query("www.example.com", 1)
        cases = {
            "short header": good[:11],
            "truncated question": good[:-1],
            "response bit": query("www.example.com", 1, flags=0x8100),
            "non-query opcode": query("www.example.com", 1, flags=0x2800),
            "no question": query("www.example.com", 1, qdcount=0),
            "two questions": query("www.example.com", 1, qdcount=2),
            "compression pointer": good[:12] + b"\xc0\x0c" + good[-4:],
            "label overrun": good[:12] + b"\x3fwww" + good[-4:],
            "empty": b"",
        }
        for label, data in cases.items():
            with self.subTest(label):
                self.assertIsNone(dns.parse_query(data))


class RespondTest(unittest.TestCase):
    def respond(self, data):
        return dns.respond(data, NAMES, FAKE)

    def test_a_returns_fake_address_with_ttl_60(self):
        response = self.respond(query("www.example.com", 1))
        qid, flags, qdcount, ancount, nscount, _ = header(response)
        self.assertEqual(qid, 0x1234)
        self.assertTrue(flags & 0x8000)
        self.assertTrue(flags & 0x0400)
        self.assertTrue(flags & 0x0100)
        self.assertEqual(flags & 0x000F, dns.NOERROR)
        self.assertEqual((qdcount, ancount, nscount), (1, 1, 0))
        answers, _ = sections(response)
        self.assertEqual(answers, [(1, 1, 60, bytes([198, 18, 0, 7]))])

    def test_name_match_ignores_case_and_trailing_dot(self):
        response = self.respond(query("WWW.EXAMPLE.COM.", 1))
        self.assertEqual(header(response)[3], 1)

    def test_other_types_return_nodata_with_soa_minimum_60(self):
        for qtype in (28, 65, 64, 15, 255):
            with self.subTest(qtype=qtype):
                response = self.respond(query("www.example.com", qtype))
                _, flags, _, ancount, nscount, _ = header(response)
                self.assertEqual(flags & 0x000F, dns.NOERROR)
                self.assertEqual((ancount, nscount), (0, 1))
                _, authority = sections(response)
                rtype, rclass, ttl, rdata = authority[0]
                self.assertEqual((rtype, rclass, ttl), (6, 1, 60))
                minimum = struct.unpack("!I", rdata[-4:])[0]
                self.assertEqual(minimum, 60)

    def test_other_names_are_refused(self):
        for name in ("example.com", "a.www.example.com", "www.example.org"):
            with self.subTest(name=name):
                response = self.respond(query(name, 1))
                _, flags, qdcount, ancount, nscount, _ = header(response)
                self.assertEqual(flags & 0x000F, dns.REFUSED)
                self.assertEqual((qdcount, ancount, nscount), (1, 0, 0))

    def test_non_internet_class_is_refused(self):
        response = self.respond(query("www.example.com", 1, qclass=3))
        self.assertEqual(header(response)[1] & 0x000F, dns.REFUSED)

    def test_response_echoes_the_question(self):
        data = query("www.example.com", 1)
        response = self.respond(data)
        self.assertEqual(response[12:len(data)], data[12:])

    def test_malformed_is_dropped(self):
        self.assertIsNone(self.respond(b"\x00" * 5))


if __name__ == "__main__":
    unittest.main()
