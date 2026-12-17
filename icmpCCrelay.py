#!/usr/bin/env python3
"""Room relay for icmpCC.

Clients poll about once a second with an echo request. Queued chat words
go back as echo replies, one per poll, so a raw socket can read them.
The body stays a 56-byte ping. Quiet members are dropped.
"""

from __future__ import annotations

import argparse
import socket
import sys
import time
from collections import deque

from icmpCC import (
    MAX_FRAME,
    OP_JOIN,
    OP_MSG,
    OP_POLL,
    PAYLOAD,
    build_icmp,
    guess_ip,
    parse_ipv4_icmp,
    read_ping,
    take_frame,
    take_room,
    valid_room,
)

QUEUE_MAX = 32


class Relay:
    def __init__(self, ttl: float, verbose: bool, addr: str = "") -> None:
        self.ttl = ttl
        self.verbose = verbose
        self.addr = addr
        self.prune_every = 30.0
        self.rooms: dict[str, set[tuple[str, int]]] = {}
        self.member_room: dict[tuple[str, int], str] = {}
        self.joins: dict[tuple[str, int], list[int]] = {}
        self.partial: dict[tuple[str, int], list[int]] = {}
        self.partial_bodies: dict[tuple[str, int], list[bytes]] = {}
        self.outbox: dict[tuple[str, int], deque[list[bytes]]] = {}
        self.current: dict[tuple[str, int], list[bytes]] = {}
        self.seen: dict[tuple[str, int], float] = {}

    def log(self, text: str) -> None:
        if self.verbose:
            print(text, file=sys.stderr, flush=True)

    def _drop(self, key: tuple[str, int]) -> None:
        room = self.member_room.pop(key, None)
        if room and key in self.rooms.get(room, ()):
            self.rooms[room].discard(key)
            if not self.rooms[room]:
                del self.rooms[room]
        self.joins.pop(key, None)
        self.partial.pop(key, None)
        self.partial_bodies.pop(key, None)
        self.outbox.pop(key, None)
        self.current.pop(key, None)
        self.seen.pop(key, None)

    def prune(self, now: float | None = None) -> None:
        now = time.time() if now is None else now
        for key, seen in list(self.seen.items()):
            if now - seen > self.ttl:
                self.log(f"pruned {key[0]} ident {key[1]}")
                self._drop(key)

    def on_request(self, src: str, ident: int, payload: bytes) -> bytes | None:
        """Handle one echo request. Return a reply body, or None."""
        got = read_ping(payload)
        if not got or len(payload) < PAYLOAD:
            return None
        op, word = got
        key = (src, ident & 0xFFFF)
        self.seen[key] = time.time()
        body = bytes(payload[:PAYLOAD])
        if op == OP_JOIN:
            buf = self.joins.setdefault(key, [])
            buf.append(word)
            room = take_room(buf)
            if room is None:
                return None
            self.joins.pop(key, None)
            if not room or not valid_room(room):
                return None
            old = self.member_room.get(key)
            if old and old != room and key in self.rooms.get(old, ()):
                self.rooms[old].discard(key)
                if not self.rooms[old]:
                    del self.rooms[old]
            self.member_room[key] = room
            self.rooms.setdefault(room, set()).add(key)
            self.outbox.setdefault(key, deque())
            self.log(f"join {src} ident {key[1]} room {room}")
            return None
        if key not in self.member_room:
            return None
        if op == OP_POLL:
            current = self.current.get(key)
            if not current:
                box = self.outbox.get(key)
                if not box:
                    return None
                current = box.popleft()
                self.current[key] = current
            reply = current.pop(0)
            if not current:
                self.current.pop(key, None)
            self.log(f"poll {src} ident {key[1]} -> 1")
            return reply
        if op == OP_MSG:
            room = self.member_room[key]
            words = self.partial.setdefault(key, [])
            bodies = self.partial_bodies.setdefault(key, [])
            words.append(word)
            bodies.append(body)
            if words[0] <= 0 or words[0] > MAX_FRAME:
                self.partial.pop(key, None)
                self.partial_bodies.pop(key, None)
                return None
            need = 1 + (words[0] + 1) // 2
            if len(words) < need:
                return None
            if take_frame(words) is None:
                self.partial.pop(key, None)
                self.partial_bodies.pop(key, None)
                return None
            block = list(bodies)
            self.partial.pop(key, None)
            self.partial_bodies.pop(key, None)
            others = [other for other in self.rooms.get(room, ()) if other != key]
            for other in others:
                box = self.outbox.setdefault(other, deque())
                if len(box) >= QUEUE_MAX:
                    box.popleft()
                box.append(block)
            if others:
                self.log(f"fwd {src} ident {key[1]} -> {len(others)} in {room} ({len(block)} echoes)")
            return None
        return None


def serve(relay: Relay, addr_filter: str) -> None:
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    except PermissionError as exc:
        raise SystemExit(
            "relay нужен raw ICMP. Запустите от root или с CAP_NET_RAW:\n"
            "  sudo python3 icmpCCrelay.py"
        ) from exc
    sock.settimeout(0.5)
    shown = addr_filter or guess_ip()
    print(f"icmpCC relay  clients --relay {shown}  ttl {relay.ttl:.0f}s", flush=True)
    last_prune = time.time()
    try:
        while True:
            try:
                packet, _addr = sock.recvfrom(65535)
            except socket.timeout:
                packet = b""
            now = time.time()
            if now - last_prune >= relay.prune_every:
                relay.prune(now)
                last_prune = now
            if not packet:
                continue
            parsed = parse_ipv4_icmp(packet)
            if not parsed:
                continue
            src, typ, ident, seq, payload = parsed
            if typ != 8:
                continue
            if addr_filter:
                ihl = (packet[0] & 0x0F) * 4
                dest = socket.inet_ntoa(packet[16:20]) if len(packet) >= 20 else ""
                if dest != addr_filter:
                    continue
            reply = relay.on_request(src, ident, payload)
            if reply is None:
                continue
            packet_out = build_icmp(0, ident, seq, reply)
            try:
                sock.sendto(packet_out, (src, 0))
            except OSError:
                continue
    except KeyboardInterrupt:
        print()
    finally:
        sock.close()


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="icmpCCrelay.py",
        description="Relay ICMP lab rooms. Answers polls with echo replies.",
    )
    parser.add_argument("--addr", default="", help="адрес, который клиенты передают в --relay; пусто — принять любой")
    parser.add_argument("--ttl", default="60s", help="забыть тех, кто молчит дольше")
    parser.add_argument("--prune-every", default="30s", help="как часто проверять тихих участников")
    parser.add_argument("--verbose", action="store_true", help="писать join, poll и пересылку в stderr")
    args = parser.parse_args()

    def seconds(value: str) -> float:
        text = value.strip()
        if text.endswith("s"):
            text = text[:-1]
        try:
            number = float(text)
        except ValueError:
            parser.error(f"not a duration: {value}")
        if number <= 0:
            parser.error("duration must be positive")
        return number

    relay = Relay(seconds(args.ttl), args.verbose, args.addr)
    # prune-every is the advertised check period; the loop also prunes about once a second.
    relay.prune_every = seconds(args.prune_every)
    serve(relay, args.addr)


if __name__ == "__main__":
    main()
