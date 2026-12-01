import argparse
import ipaddress
import json
import sys
from urllib.parse import urlsplit

ADDRESS_KEYS = {"results", "address_list", "ip_endpoints", "addresses"}
HOST_KEYS = {"host", "hostname"}
DOH_MARKERS = ("dns.google", "dns-query")
NOTE_MARKERS = ("reason", "unhandled", "secure_dns", "doh")


def host_of(value):
    text = value.strip().lower()
    if "://" not in text:
        text = "//" + text
    return (urlsplit(text).hostname or "").rstrip(".")


def address_of(value):
    text = value.strip()
    candidates = [text]
    if text.startswith("[") and "]" in text:
        candidates.append(text[1:text.index("]")])
    elif text.count(":") == 1:
        candidates.append(text.rsplit(":", 1)[0])
    for candidate in candidates:
        try:
            return str(ipaddress.ip_address(candidate))
        except ValueError:
            continue
    return None


def strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from strings(item)


def items(value):
    if isinstance(value, dict):
        for key, item in value.items():
            yield key, item
            yield from items(item)
    elif isinstance(value, list):
        for item in value:
            yield from items(item)


def parse(text):
    names = {}
    events = []
    for line in text.splitlines():
        line = line.strip().rstrip(",")
        if line.startswith('{"constants"'):
            try:
                constants = json.loads(line.split(":", 1)[1])
                names = {number: name for name, number in constants.get("logEventTypes", {}).items()}
            except ValueError:
                pass
            continue
        if not line.startswith("{"):
            continue
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if isinstance(entry, dict) and "source" in entry:
            entry["type_name"] = names.get(entry.get("type"), str(entry.get("type")))
            events.append(entry)
    return events


def summarize(text, host):
    host = host.lower().rstrip(".")
    events = parse(text)
    by_source = {}
    for entry in events:
        by_source.setdefault(entry["source"].get("id"), []).append(entry)
    addresses = set()
    for source_events in by_source.values():
        params = [entry.get("params") or {} for entry in source_events]
        if not any(
            key in HOST_KEYS and isinstance(value, str) and host_of(value) == host
            for p in params for key, value in items(p)
        ):
            continue
        for p in params:
            for key, value in items(p):
                if key in ADDRESS_KEYS:
                    addresses.update(filter(None, map(address_of, strings(value))))
    connect_addresses = set()
    doh_events = set()
    dns_config = []
    notes = []
    for entry in events:
        name = entry["type_name"]
        params = entry.get("params") or {}
        if name.startswith("TCP_CONNECT") and isinstance(params.get("address"), str):
            connect_addresses.add(address_of(params["address"]))
        if any(marker in text_value for text_value in strings(params) for marker in DOH_MARKERS) or any(
            key == "secure" and value is True for key, value in items(params)
        ):
            doh_events.add(name)
        if "DNS_CONFIG" in name:
            dns_config.append(params)
        for key, value in items(params):
            if any(marker in key.lower() for marker in NOTE_MARKERS) and not isinstance(value, (dict, list)):
                note = {"type": name, "key": key, "value": value}
                if note not in notes and len(notes) < 20:
                    notes.append(note)
    return {
        "event_count": len(events),
        "addresses": sorted(addresses),
        "connect_addresses": sorted(filter(None, connect_addresses)),
        "doh_used": bool(doh_events),
        "doh_events": sorted(doh_events),
        "dns_config": dns_config[-3:],
        "notes": notes,
    }


def verdict(summary, fake):
    if not summary["event_count"]:
        return "INCONCLUSIVE_NO_NETLOG"
    if any(address != fake for address in summary["addresses"]):
        return "BYPASSES_NRPT"
    if fake in summary["addresses"]:
        return "FOLLOWS_NRPT"
    return "INCONCLUSIVE_NO_RESOLUTION"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("path")
    parser.add_argument("--host", default="www.example.com")
    parser.add_argument("--fake", default="198.18.0.7")
    args = parser.parse_args()
    try:
        with open(args.path, encoding="utf-8", errors="replace") as handle:
            text = handle.read()
    except OSError as error:
        text = ""
        print(json.dumps({"read_error": str(error)}), file=sys.stderr)
    summary = summarize(text, args.host)
    summary["verdict"] = verdict(summary, args.fake)
    print(json.dumps(summary))


if __name__ == "__main__":
    main()
