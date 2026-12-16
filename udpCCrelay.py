#!/usr/bin/env python3
"""UDP room relay for CutC-chat.

Forwards each datagram at once, so the pauses between a sender's packets
still reach the rest of the room. Quiet members are dropped.
"""

from __future__ import annotations

import argparse
import secrets
import socket
import sys
import threading
import time


def valid_room(room: str) -> bool:
    if not 1 <= len(room) <= 32:
        return False
    return all(ch.isalnum() or ch in "_.-" for ch in room)


def parse_seconds(value: str) -> float:
    text = value.strip()
    if text.endswith("s"):
        text = text[:-1]
    try:
        number = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a duration: {value}") from None
    if number <= 0:
        raise argparse.ArgumentTypeError("duration must be positive")
    return number


def main() -> int:
    parser = argparse.ArgumentParser(prog="relay.py")
    parser.add_argument("--bind", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=12000)
    parser.add_argument("--ttl", type=parse_seconds, default=60.0, help="drop members quiet longer than this (default 60s)")
    parser.add_argument("--prune-every", type=parse_seconds, default=30.0)
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("port must be from 1 to 65535")

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind((args.bind, args.port))
    except OSError as error:
        print(f"cannot bind {args.bind}:{args.port}: {error}", file=sys.stderr)
        return 1

    # room -> addr -> {"seen": float, "id": bytes}
    rooms: dict[str, dict[tuple[str, int], dict]] = {}
    lock = threading.Lock()
    running = True

    def log(text: str) -> None:
        if args.verbose:
            print(text, file=sys.stderr, flush=True)

    def find(addr: tuple[str, int]) -> tuple[str, dict] | None:
        for room, members in rooms.items():
            info = members.get(addr)
            if info is not None:
                return room, info
        return None

    def prune() -> None:
        while running:
            time.sleep(args.prune_every)
            now = time.time()
            with lock:
                for room, members in list(rooms.items()):
                    for addr, info in list(members.items()):
                        if now - info["seen"] > args.ttl:
                            del members[addr]
                            log(f"pruned {addr[0]}:{addr[1]} from {room}")
                    if not members:
                        del rooms[room]

    threading.Thread(target=prune, name="cutc-prune", daemon=True).start()
    print(f"CutC-chat relay on {args.bind}:{args.port}  ttl {args.ttl:.0f}s", flush=True)

    while True:
        try:
            data, addr = sock.recvfrom(4096)
        except OSError:
            return 0
        now = time.time()
        with lock:
            if data.startswith(b"CUTCJOIN "):
                room = data[9:].decode("utf-8", "replace").strip()
                if not valid_room(room):
                    continue
                for other, members in list(rooms.items()):
                    if other != room and addr in members:
                        del members[addr]
                        if not members:
                            del rooms[other]
                members = rooms.setdefault(room, {})
                info = members.get(addr)
                if info is None:
                    info = {"seen": now, "id": secrets.token_hex(2).encode()}
                    members[addr] = info
                    log(f"join {addr[0]}:{addr[1]} room {room}")
                else:
                    info["seen"] = now
                continue

            found = find(addr)
            if found is None:
                continue
            room, info = found
            info["seen"] = now
            tagged = b"@" + info["id"] + b" " + data
            targets = [other for other in rooms.get(room, {}) if other != addr]
        for other in targets:
            try:
                sock.sendto(tagged, other)
            except OSError:
                continue
        if args.verbose and targets:
            kind = "ack" if data.startswith(b"CUTCACK") else "fwd"
            log(f"{kind} {addr[0]}:{addr[1]} -> {len(targets)} in {room}")


if __name__ == "__main__":
    sys.exit(main())
