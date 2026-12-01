import argparse
import asyncio
import json
import os
import re
import socket
import struct
import subprocess
import sys
import time

MAGIC = b"GSH1"


def pack(blob):
    return MAGIC + struct.pack("!I", len(blob)) + blob


def unpack(data):
    if len(data) < 8 or data[:4] != MAGIC:
        return None
    (length,) = struct.unpack("!I", data[4:8])
    if len(data) != 8 + length:
        return None
    return data[8:]


def integrity_level(whoami_text):
    match = re.search(r"Mandatory Label\\(\w+) Mandatory Level", whoami_text)
    return match.group(1) if match else None


def write_atomic(path, data):
    with open(path + ".tmp", "wb") as handle:
        handle.write(data)
    os.replace(path + ".tmp", path)


def wait_for_file(path, seconds, decode):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        try:
            with open(path, "rb") as handle:
                value = decode(handle.read())
            if value is not None:
                return value
        except OSError:
            pass
        time.sleep(0.1)
    return None


def whoami():
    try:
        return subprocess.run(
            ["whoami", "/user", "/groups"], capture_output=True, text=True, timeout=10
        ).stdout
    except (OSError, subprocess.SubprocessError) as error:
        return f"whoami failed: {error}"


class Log:
    def __init__(self, directory, role):
        self.path = os.path.join(directory, f"{role}.log")

    def __call__(self, event, **fields):
        with open(self.path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(dict(event=event, time=time.time(), **fields)) + "\n")


def decode_pid(data):
    text = data.decode("ascii", "replace").strip()
    return int(text) if text.isdigit() else None


def sender(directory):
    log = Log(directory, "sender")
    who = whoami()
    log("started", pid=os.getpid(), integrity=integrity_level(who), whoami=who)
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("0.0.0.0", 0))
    server.listen(1)
    log("listening", port=server.getsockname()[1])
    conn, peer = server.accept()
    log("accepted", peer=list(peer))
    pid = wait_for_file(os.path.join(directory, "receiver.pid"), 30, decode_pid)
    if pid is None:
        log("error", error="no receiver pid")
        return 1
    try:
        blob = conn.share(pid)
    except OSError as error:
        log("error", error=f"share: {error!r}")
        return 1
    write_atomic(os.path.join(directory, "share.bin"), pack(blob))
    log("shared", receiver_pid=pid, bytes=len(blob))
    done = wait_for_file(os.path.join(directory, "receiver.done"), 60, lambda data: data or None)
    log("finished", receiver_done=done is not None)
    conn.close()
    server.close()
    return 0


class Exchange:
    def __init__(self):
        self.received = bytearray()
        self.stage = "recv"


def check_ping(state):
    state.stage = "verify"
    if bytes(state.received) != b"ping":
        raise ValueError(f"unexpected {bytes(state.received)!r}")
    state.stage = "send"


async def exchange(loop, sock, state):
    state.stage = "recv"
    while len(state.received) < 4:
        chunk = await loop.sock_recv(sock, 4 - len(state.received))
        if not chunk:
            raise ConnectionError("closed before ping")
        state.received += chunk
    check_ping(state)
    await loop.sock_sendall(sock, b"pong")
    state.stage = "done"


def exchange_iocp(sock, seconds, state):
    sock.setblocking(False)
    loop = asyncio.ProactorEventLoop()
    try:
        loop.run_until_complete(asyncio.wait_for(exchange(loop, sock, state), seconds))
    finally:
        loop.close()


def exchange_blocking(sock, seconds, state):
    sock.settimeout(seconds)
    state.stage = "recv"
    while len(state.received) < 4:
        chunk = sock.recv(4 - len(state.received))
        if not chunk:
            raise ConnectionError("closed before ping")
        state.received += chunk
    check_ping(state)
    sock.sendall(b"pong")
    state.stage = "done"


def receiver(directory):
    log = Log(directory, "receiver")
    who = whoami()
    log("started", pid=os.getpid(), integrity=integrity_level(who), whoami=who)
    write_atomic(os.path.join(directory, "receiver.pid"), str(os.getpid()).encode("ascii"))
    blob = wait_for_file(os.path.join(directory, "share.bin"), 90, unpack)
    if blob is None:
        log("error", error="no share blob")
        return 1
    try:
        sock = socket.fromshare(blob)
    except OSError as error:
        log("error", error=f"fromshare: {error!r}")
        write_atomic(os.path.join(directory, "receiver.done"), b"1")
        return 1
    log("imported", family=int(sock.family), type=int(sock.type), peer=list(sock.getpeername()))
    mode = None
    state = Exchange()
    try:
        exchange_iocp(sock, 20, state)
        mode = "iocp"
    except Exception as error:
        log("iocp_failed", error=repr(error), stage=state.stage, received=len(state.received))
        try:
            exchange_blocking(sock, 20, state)
            mode = "blocking"
        except Exception as error:
            log("blocking_failed", error=repr(error), stage=state.stage, received=len(state.received))
    log("result", mode=mode)
    write_atomic(os.path.join(directory, "receiver.done"), b"1")
    sock.close()
    return 0 if mode else 1


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("role", choices=["sender", "receiver"])
    parser.add_argument("--dir", required=True)
    args = parser.parse_args()
    role = sender if args.role == "sender" else receiver
    try:
        sys.exit(role(args.dir))
    except Exception as error:
        Log(args.dir, args.role)("error", error=repr(error))
        sys.exit(1)


if __name__ == "__main__":
    main()
