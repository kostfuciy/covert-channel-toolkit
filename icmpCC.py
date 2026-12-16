#!/usr/bin/env python3
"""Lab chat: the line you type travels inside an ICMP echo payload.

Both sides send echo requests to --peer and read the peer's requests.
This is a storage channel in ICMP, not a pause channel.
"""

from __future__ import annotations

import argparse
import socket
import struct
import sys
import threading
import time
import zlib

MAGIC = b"ICCL"
KIND_MSG = 1
KIND_ACK = 2
ACK_WAIT = 1.0


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for index in range(0, len(data), 2):
        total += (data[index] << 8) + data[index + 1]
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_echo(ident: int, seq: int, payload: bytes) -> bytes:
    head = struct.pack("!BBHHH", 8, 0, 0, ident & 0xFFFF, seq & 0xFFFF)
    chk = checksum(head + payload)
    head = struct.pack("!BBHHH", 8, 0, chk, ident & 0xFFFF, seq & 0xFFFF)
    return head + payload


def pack_payload(kind: int, seq: int, name: str, text: str) -> bytes:
    raw_name = name.encode("utf-8")[:32]
    raw_text = text.encode("utf-8")[:480]
    return MAGIC + bytes([kind, len(raw_name)]) + struct.pack("!H", seq & 0xFFFF) + raw_name + raw_text


def unpack_payload(payload: bytes) -> tuple[int, int, str, str] | None:
    if len(payload) < 8 or not payload.startswith(MAGIC):
        return None
    kind = payload[4]
    name_len = payload[5]
    seq = struct.unpack("!H", payload[6:8])[0]
    if len(payload) < 8 + name_len:
        return None
    try:
        name = payload[8 : 8 + name_len].decode("utf-8")
        text = payload[8 + name_len :].decode("utf-8")
    except UnicodeDecodeError:
        return None
    return kind, seq, name, text


def parse_ipv4_icmp(packet: bytes) -> tuple[str, int, int, bytes] | None:
    """Return source IP, ICMP type, ident, payload. None if this is not IPv4 ICMP."""
    if len(packet) < 28 or (packet[0] >> 4) != 4:
        return None
    ihl = (packet[0] & 0x0F) * 4
    if packet[9] != 1 or len(packet) < ihl + 8:
        return None
    src = socket.inet_ntoa(packet[12:16])
    typ, _code, _chk, ident, _seq = struct.unpack("!BBHHH", packet[ihl : ihl + 8])
    return src, typ, ident, packet[ihl + 8 :]


def banner(rows: list[str]) -> None:
    width = max(46, *(len(row) for row in rows))
    rule = "═" * width
    print(f"\033[36m╔{rule}╗\033[0m")
    for row in rows:
        print(f"\033[36m║\033[0m{row.ljust(width)}\033[36m║\033[0m")
    print(f"\033[36m╚{rule}╝\033[0m")


class Chat:
    def __init__(self, peer: str, name: str) -> None:
        self.peer = peer
        self.name = name
        self.ident = zlib.crc32(name.encode("utf-8")) & 0xFFFF or 1
        self.seq = 1
        try:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        except PermissionError as exc:
            raise SystemExit(
                "нет прав на ICMP raw socket. Запустите от root или с CAP_NET_RAW:\n"
                "  sudo python3 icmpCC.py --peer <ip> --name <имя>"
            ) from exc
        self.sock.settimeout(0.4)
        self.lock = threading.Lock()
        self.pending: dict[int, threading.Event] = {}
        self.stop = threading.Event()

    def send_payload(self, kind: int, seq: int, text: str) -> None:
        packet = build_echo(self.ident, seq, pack_payload(kind, seq, self.name, text))
        with self.lock:
            self.sock.sendto(packet, (self.peer, 0))

    def loop_recv(self) -> None:
        while not self.stop.is_set():
            try:
                packet, _addr = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                return
            parsed = parse_ipv4_icmp(packet)
            if not parsed:
                continue
            src, typ, ident, payload = parsed
            if typ != 8 or ident == self.ident or src != self.peer:
                continue
            got = unpack_payload(payload)
            if not got:
                continue
            kind, seq, name, text = got
            if kind == KIND_ACK:
                event = self.pending.get(seq)
                if event:
                    event.set()
                continue
            if kind != KIND_MSG:
                continue
            stamp = time.strftime("%H:%M:%S")
            sys.stdout.write(f"\r\033[K{stamp} {name}: {text}\n> ")
            sys.stdout.flush()
            try:
                self.send_payload(KIND_ACK, seq, "")
            except OSError:
                pass

    def send_line(self, text: str) -> None:
        seq = self.seq
        self.seq = (self.seq + 1) & 0xFFFF or 1
        event = threading.Event()
        self.pending[seq] = event
        try:
            self.send_payload(KIND_MSG, seq, text)
        except OSError as exc:
            print(f"не удалось отправить: {exc}")
            return
        if event.wait(ACK_WAIT):
            print("✓")
        else:
            print("✗ (no reply)")
        self.pending.pop(seq, None)

    def close(self) -> None:
        self.stop.set()
        self.sock.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="ICMP lab chat (echo payload)")
    parser.add_argument("--peer", required=True, help="IP собеседника")
    parser.add_argument("--name", default="user", help="имя в строке чата")
    args = parser.parse_args()
    chat = Chat(args.peer, args.name)
    banner(
        [
            "  icmpCC",
            "  lab chat inside ICMP echo",
            f"  name {args.name}   peer {args.peer}",
            "  type a line, Ctrl-D to quit",
        ]
    )
    threading.Thread(target=chat.loop_recv, daemon=True).start()
    try:
        while True:
            try:
                line = input("> ")
            except EOFError:
                print()
                break
            text = " ".join(line.split())
            if text:
                chat.send_line(text)
    except KeyboardInterrupt:
        print()
    finally:
        chat.close()


if __name__ == "__main__":
    main()
