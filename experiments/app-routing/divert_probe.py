import argparse
import ctypes
import json
import socket
import struct
import threading
import time

LAYER_NETWORK = 0
FLAG_SNIFF = 0x0001
SHUTDOWN_BOTH = 3
ADDRESS_SIZE = 80
TCP_SYN = 0x02
TCP_ACK = 0x10


def capture_filter(address):
    return f"outbound and !loopback and ip and tcp and ip.DstAddr == {address}"


def parse_ipv4_tcp(data):
    if len(data) < 20 or data[0] >> 4 != 4:
        return None
    ihl = (data[0] & 0x0F) * 4
    fragment_offset = struct.unpack("!H", data[6:8])[0] & 0x1FFF
    if data[9] != 6 or fragment_offset or ihl < 20 or len(data) < ihl + 14:
        return None
    sport, dport = struct.unpack("!HH", data[ihl:ihl + 4])
    return {
        "src": socket.inet_ntoa(data[12:16]),
        "dst": socket.inet_ntoa(data[16:20]),
        "sport": sport,
        "dport": dport,
        "flags": data[ihl + 13],
    }


def is_syn_to(packet, address, port):
    return (
        packet["dst"] == address
        and packet["dport"] == port
        and packet["flags"] & (TCP_SYN | TCP_ACK) == TCP_SYN
    )


def load(dll_path):
    dll = ctypes.CDLL(dll_path, use_last_error=True)
    dll.WinDivertOpen.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_int16, ctypes.c_uint64]
    dll.WinDivertOpen.restype = ctypes.c_void_p
    dll.WinDivertRecv.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint, ctypes.POINTER(ctypes.c_uint), ctypes.c_void_p,
    ]
    dll.WinDivertRecv.restype = ctypes.c_int
    dll.WinDivertShutdown.argtypes = [ctypes.c_void_p, ctypes.c_int]
    dll.WinDivertShutdown.restype = ctypes.c_int
    dll.WinDivertClose.argtypes = [ctypes.c_void_p]
    dll.WinDivertClose.restype = ctypes.c_int
    return dll


def connect(address, port, timeout):
    started = time.monotonic()
    try:
        socket.create_connection((address, port), timeout=timeout).close()
        outcome = "connected"
    except socket.timeout:
        outcome = "timeout"
    except OSError as error:
        outcome = f"error: {error}"
    return {"outcome": outcome, "elapsed_ms": round((time.monotonic() - started) * 1000)}


def probe(dll_path, address, port, timeout):
    result = {"filter": capture_filter(address), "opened": False, "syn_seen": False, "packets": []}
    dll = load(dll_path)
    handle = dll.WinDivertOpen(capture_filter(address).encode("ascii"), LAYER_NETWORK, 0, FLAG_SNIFF)
    if handle is None or handle == ctypes.c_void_p(-1).value:
        result["open_error"] = ctypes.get_last_error()
        return result
    result["opened"] = True
    seen = threading.Event()

    def receive():
        buffer = ctypes.create_string_buffer(65535)
        address_buffer = ctypes.create_string_buffer(ADDRESS_SIZE)
        length = ctypes.c_uint(0)
        while dll.WinDivertRecv(handle, buffer, len(buffer), ctypes.byref(length), address_buffer):
            packet = parse_ipv4_tcp(buffer.raw[:length.value])
            if packet is None:
                continue
            if len(result["packets"]) < 16:
                result["packets"].append(packet)
            if is_syn_to(packet, address, port):
                seen.set()
        result["recv_end_error"] = ctypes.get_last_error()

    reader = threading.Thread(target=receive, daemon=True)
    reader.start()
    try:
        result["connect"] = connect(address, port, timeout)
        result["syn_seen"] = seen.wait(timeout)
    finally:
        result["shutdown_ok"] = bool(dll.WinDivertShutdown(handle, SHUTDOWN_BOTH))
        reader.join(5)
        result["reader_alive"] = reader.is_alive()
        if not result["reader_alive"]:
            dll.WinDivertClose(handle)
    return dict(result, packets=list(result["packets"]))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--dll", required=True)
    parser.add_argument("--address", default="198.18.0.7")
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--timeout", type=float, default=5.0)
    args = parser.parse_args()
    try:
        result = probe(args.dll, args.address, args.port, args.timeout)
    except OSError as error:
        result = {"opened": False, "syn_seen": False, "load_error": str(error)}
    print(json.dumps(result), flush=True)


if __name__ == "__main__":
    main()
