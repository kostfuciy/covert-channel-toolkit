#!/usr/bin/env python3
"""Lab DNS channel.

`recv` is a tiny DNS server on a high port. `send` hides a short line in
the labels of ordinary A queries aimed at that server. Nothing here talks
to the public DNS tree.
"""

from __future__ import annotations

import argparse
import base64
import socket
import sys
import time

CHUNK = 48
ZONE = "ch.lab"


def b32encode(data: bytes) -> str:
    return base64.b32encode(data).decode("ascii").rstrip("=").lower()


def b32decode(text: str) -> bytes:
    padded = text.upper() + ("=" * ((8 - len(text) % 8) % 8))
    return base64.b32decode(padded, casefold=True)


def encode_name(name: str) -> bytes:
    out = bytearray()
    for label in name.rstrip(".").split("."):
        raw = label.encode("ascii")
        if not raw or len(raw) > 63:
            raise ValueError(f"плохая DNS-метка: {label!r}")
        out.append(len(raw))
        out.extend(raw)
    out.append(0)
    return bytes(out)


def decode_name(packet: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    hops = 0
    while True:
        if offset >= len(packet):
            raise ValueError("обрезанное DNS-имя")
        length = packet[offset]
        if length == 0:
            return ".".join(labels), offset + 1
        if length & 0xC0:
            raise ValueError("сжатие имён в запросе не используется")
        offset += 1
        labels.append(packet[offset : offset + length].decode("ascii"))
        offset += length
        hops += 1
        if hops > 16:
            raise ValueError("слишком длинное DNS-имя")


def build_query(qname: str, ident: int) -> bytes:
    header = ident.to_bytes(2, "big") + b"\x01\x00" + b"\x00\x01" + b"\x00\x00\x00\x00\x00\x00"
    return header + encode_name(qname) + b"\x00\x01\x00\x01"


def build_reply(query: bytes) -> bytes:
    if len(query) < 12:
        raise ValueError("короткий запрос")
    ident = query[:2]
    qname_end = 12
    while qname_end < len(query) and query[qname_end] != 0:
        qname_end += query[qname_end] + 1
    qname_end += 1
    question = query[12 : qname_end + 4]
    header = ident + b"\x84\x00" + b"\x00\x01\x00\x01" + b"\x00\x00\x00\x00"
    answer = b"\xc0\x0c" + b"\x00\x01\x00\x01" + b"\x00\x00\x00\x00" + b"\x00\x04" + bytes([127, 0, 0, 1])
    return header + question + answer


def frame_labels(name: str, text: str) -> list[str]:
    blob = b32encode(f"{name}\n{text}".encode("utf-8"))
    parts = [blob[index : index + CHUNK] for index in range(0, len(blob), CHUNK)] or [""]
    total = len(parts)
    return [f"c{index:02d}t{total:02d}{part}" for index, part in enumerate(parts)]


def take_label(qname: str) -> str | None:
    labels = qname.lower().rstrip(".").split(".")
    if len(labels) < 3 or labels[-2:] != ZONE.split("."):
        return None
    return labels[0]


class Inbox:
    def __init__(self) -> None:
        self.parts: dict[int, str] = {}
        self.total: int | None = None

    def push(self, label: str) -> str | None:
        if len(label) < 6 or label[0] != "c" or label[3] != "t":
            return None
        try:
            index = int(label[1:3])
            total = int(label[4:6])
        except ValueError:
            return None
        chunk = label[6:]
        if self.total != total:
            self.parts = {}
            self.total = total
        self.parts[index] = chunk
        if len(self.parts) != total or any(i not in self.parts for i in range(total)):
            return None
        raw = "".join(self.parts[i] for i in range(total))
        self.parts = {}
        self.total = None
        try:
            text = b32decode(raw).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return None
        if "\n" not in text:
            return None
        who, line = text.split("\n", 1)
        stamp = time.strftime("%H:%M:%S")
        return f"{stamp} {who}: {line}"


def serve(bind: str, port: int) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.bind((bind, port))
    except OSError as exc:
        raise SystemExit(f"не удалось занять {bind}:{port}: {exc}") from exc
    print(f"dnsCC recv  {bind}:{port}  zone {ZONE}", flush=True)
    print("жду запросы, Ctrl-C чтобы выйти", flush=True)
    inbox = Inbox()
    try:
        while True:
            data, addr = sock.recvfrom(512)
            try:
                qname, _end = decode_name(data, 12)
                label = take_label(qname)
                if label:
                    line = inbox.push(label)
                    if line:
                        print(line, flush=True)
                sock.sendto(build_reply(data), addr)
            except (ValueError, IndexError, UnicodeError):
                continue
    except KeyboardInterrupt:
        print()
    finally:
        sock.close()


def transmit(server: str, port: int, name: str, text: str) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(1.5)
    try:
        for index, label in enumerate(frame_labels(name, text)):
            query = build_query(f"{label}.{ZONE}", 0x1000 + index)
            sock.sendto(query, (server, port))
            try:
                sock.recvfrom(512)
            except socket.timeout:
                raise SystemExit(f"нет ответа от {server}:{port} — recv запущен?") from None
    finally:
        sock.close()
    print("✓", flush=True)


def send_loop(server: str, port: int, name: str, message: str | None) -> None:
    print(f"dnsCC send  {name} -> {server}:{port}", flush=True)
    if message is not None:
        transmit(server, port, name, " ".join(message.split()))
        return
    print("строка уходит в DNS-метки, Ctrl-D чтобы выйти", flush=True)
    try:
        while True:
            try:
                line = input("> ")
            except EOFError:
                print()
                return
            text = " ".join(line.split())
            if text:
                transmit(server, port, name, text)
    except KeyboardInterrupt:
        print()


def main() -> None:
    parser = argparse.ArgumentParser(description="lab DNS channel (local resolver only)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    recv_p = sub.add_parser("recv", help="поднять lab DNS и печатать входящие")
    recv_p.add_argument("--bind", default="127.0.0.1")
    recv_p.add_argument("--port", type=int, default=5353)

    send_p = sub.add_parser("send", help="отправить строку DNS-запросами")
    send_p.add_argument("--server", required=True)
    send_p.add_argument("--port", type=int, default=5353)
    send_p.add_argument("--name", default="user")
    send_p.add_argument("--message", help="если не задано — интерактивный ввод")

    args = parser.parse_args()
    if args.cmd == "recv":
        serve(args.bind, args.port)
        return
    send_loop(args.server, args.port, args.name, args.message)


if __name__ == "__main__":
    main()
