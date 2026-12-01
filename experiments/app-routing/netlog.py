import argparse
import ipaddress
import json
import sys
from urllib.parse import urlsplit

ADDRESS_KEYS = {"results", "address_list", "ip_endpoints", "addresses"}
HOST_KEYS = {"host", "hostname"}
DOH_MARKERS = ("dns.google", "dns-query")
NOTE_MARKERS = ("reason", "unhandled", "secure_dns", "doh")
MODE_OFF = {"0", "off", "false", "none"}


def host_of(value):
    text = value.strip().lower()
    if "://" not in text:
        text = "//" + text
    return (urlsplit(text).hostname or "").rstrip(".")


def endpoint_of(value):
    text = value.strip()
    candidates = [(text, None)]
    if text.startswith("[") and "]" in text:
        port = text[text.index("]") + 2:]
        candidates.append((text[1:text.index("]")], port))
    elif text.count(":") == 1:
        candidates.append(tuple(text.rsplit(":", 1)))
    for candidate, port in candidates:
        try:
            return str(ipaddress.ip_address(candidate)), int(port) if port and port.isdigit() else None
        except ValueError:
            continue
    return None, None


def address_of(value):
    return endpoint_of(value)[0]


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
    resolution_errors = []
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
                if key == "net_error" and value not in resolution_errors:
                    resolution_errors.append(value)
    connect_addresses = set()
    http_connect_addresses = set()
    doh_events = set()
    doh_configured = False
    secure_dns_modes = []
    secure_dns_policies = []
    dns_config = []
    notes = []
    for entry in events:
        name = entry["type_name"]
        params = entry.get("params") or {}
        if name.startswith("TCP_CONNECT") and isinstance(params.get("address"), str):
            address, port = endpoint_of(params["address"])
            if address:
                connect_addresses.add(address)
                if port == 80:
                    http_connect_addresses.add(address)
        mentions_doh = any(marker in text_value for text_value in strings(params) for marker in DOH_MARKERS)
        if "DNS_CONFIG" in name:
            dns_config.append(params)
            doh_configured = doh_configured or mentions_doh
        elif mentions_doh or any(key == "secure" and value is True for key, value in items(params)):
            doh_events.add(name)
        for key, value in items(params):
            if isinstance(value, (dict, list)):
                continue
            if "secure_dns_mode" in key.lower() and value not in secure_dns_modes:
                secure_dns_modes.append(value)
            if key.lower() == "secure_dns_policy" and value not in secure_dns_policies:
                secure_dns_policies.append(value)
        for key, value in items(params):
            if any(marker in key.lower() for marker in NOTE_MARKERS) and not isinstance(value, (dict, list)):
                note = {"type": name, "key": key, "value": value}
                if note not in notes and len(notes) < 20:
                    notes.append(note)
    return {
        "event_count": len(events),
        "addresses": sorted(addresses),
        "resolution_errors": resolution_errors,
        "connect_addresses": sorted(connect_addresses),
        "http_connect_addresses": sorted(http_connect_addresses),
        "doh_used": bool(doh_events),
        "doh_events": sorted(doh_events),
        "doh_configured": doh_configured,
        "secure_dns_modes": secure_dns_modes,
        "secure_mode_active": any(str(mode).lower() not in MODE_OFF for mode in secure_dns_modes),
        "secure_dns_policies": secure_dns_policies,
        "dns_config": dns_config[-3:],
        "notes": notes,
    }


def verdict(summary, fake, expect_doh=False):
    if not summary["event_count"]:
        return "INCONCLUSIVE_NO_NETLOG"
    if expect_doh and not (summary["doh_used"] or summary["doh_configured"] or summary["secure_mode_active"]):
        return "INCONCLUSIVE_POLICY_NOT_APPLIED"
    addresses = summary["addresses"] or summary["http_connect_addresses"]
    if any(address != fake for address in addresses):
        return "BYPASSES_NRPT"
    if fake in addresses:
        return "FOLLOWS_NRPT"
    if summary["resolution_errors"]:
        return "RESOLUTION_FAILED"
    return "INCONCLUSIVE_NO_RESOLUTION"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("path")
    parser.add_argument("--host", default="www.example.com")
    parser.add_argument("--fake", default="198.18.0.7")
    parser.add_argument("--expect-doh", action="store_true")
    args = parser.parse_args()
    try:
        with open(args.path, encoding="utf-8", errors="replace") as handle:
            text = handle.read()
    except OSError as error:
        text = ""
        print(json.dumps({"read_error": str(error)}), file=sys.stderr)
    summary = summarize(text, args.host)
    summary["verdict"] = verdict(summary, args.fake, args.expect_doh)
    print(json.dumps(summary))


if __name__ == "__main__":
    main()
