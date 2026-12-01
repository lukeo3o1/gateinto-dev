import argparse
import json
import socket
import struct
import sys
from collections import namedtuple

NOERROR = 0
REFUSED = 5
TYPE_A = 1
TYPE_SOA = 6
CLASS_IN = 1
TTL = 60
NAME_POINTER = b"\xc0\x0c"

Query = namedtuple("Query", "qid flags name qtype qclass question")


def encode_name(name):
    out = b""
    for label in name.split("."):
        out += bytes([len(label)]) + label.encode("ascii")
    return out + b"\x00"


SOA_RDATA = (
    encode_name("ns.gateinto.invalid")
    + encode_name("hostmaster.gateinto.invalid")
    + struct.pack("!IIIII", 1, TTL, TTL, TTL, TTL)
)


def parse_query(data):
    if len(data) < 12:
        return None
    qid, flags, qdcount = struct.unpack("!HHH", data[:6])
    if flags & 0x8000 or (flags >> 11) & 0xF != 0 or qdcount != 1:
        return None
    labels = []
    offset = 12
    while True:
        if offset >= len(data):
            return None
        length = data[offset]
        offset += 1
        if length == 0:
            break
        if length & 0xC0 or offset + length > len(data):
            return None
        labels.append(data[offset:offset + length].decode("ascii", "replace").lower())
        offset += length
    if offset + 4 > len(data):
        return None
    qtype, qclass = struct.unpack("!HH", data[offset:offset + 4])
    return Query(qid, flags, ".".join(labels), qtype, qclass, data[12:offset + 4])


def record(rtype, rdata):
    return NAME_POINTER + struct.pack("!HHIH", rtype, CLASS_IN, TTL, len(rdata)) + rdata


def build_response(query, rcode, answers=(), authority=()):
    flags = 0x8000 | 0x0400 | (query.flags & 0x0100) | rcode
    header = struct.pack("!HHHHHH", query.qid, flags, 1, len(answers), len(authority), 0)
    return header + query.question + b"".join(answers) + b"".join(authority)


def respond(data, names, address):
    query = parse_query(data)
    if query is None:
        return None
    if query.qclass != CLASS_IN or query.name not in names:
        return build_response(query, REFUSED)
    if query.qtype == TYPE_A:
        return build_response(query, NOERROR, answers=[record(TYPE_A, socket.inet_aton(address))])
    return build_response(query, NOERROR, authority=[record(TYPE_SOA, SOA_RDATA)])


def serve(sock, names, address):
    while True:
        try:
            data, peer = sock.recvfrom(4096)
        except ConnectionResetError:
            continue
        response = respond(data, names, address)
        query = parse_query(data)
        print(json.dumps({
            "event": "query",
            "peer": peer[0],
            "name": query.name if query else None,
            "type": query.qtype if query else None,
            "rcode": None if response is None else response[3] & 0x0F,
        }), flush=True)
        if response is not None:
            sock.sendto(response, peer)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bind", default="127.53.0.1")
    parser.add_argument("--port", type=int, default=53)
    parser.add_argument("--name", action="append", required=True)
    parser.add_argument("--address", default="198.18.0.7")
    args = parser.parse_args()
    names = {name.rstrip(".").lower() for name in args.name}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.bind((args.bind, args.port))
    except OSError as error:
        print(json.dumps({"event": "bind_failed", "error": str(error)}), flush=True)
        sys.exit(2)
    print(json.dumps({"event": "ready", "bind": args.bind, "port": args.port}), flush=True)
    serve(sock, names, args.address)


if __name__ == "__main__":
    main()
