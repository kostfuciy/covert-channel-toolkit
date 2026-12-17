#!/usr/bin/env python3
"""Lab DNS channel.

`recv` is a tiny DNS server. `send` hides the line in which ordinary host
names it looks up, not in a counter or a hex label. A short line is a run of
names such as www, cdn, mail, docs and api under the lab zone. Queries are a
few hundred milliseconds apart, and each query id is random. --key seals the
line with ChaCha20-Poly1305. Nothing here uses the public DNS.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import random
import socket
import struct
import sys
import time

ZONE = ("ch", "lab")
PACE_LO = 0.25
PACE_HI = 0.55
AAD = b"dnscc-msg"
MAX_FRAME = 400
# 32 everyday labels, 5 bits each. No digits, so a counter cannot sit in the name.
VOCAB = (
    "cdn", "static", "img", "images", "assets", "media", "fonts", "css",
    "mail", "smtp", "imap", "webmail", "mx", "ftp", "files", "download",
    "blog", "news", "shop", "store", "docs", "wiki", "help", "support",
    "status", "login", "account", "auth", "portal", "admin", "edge", "origin",
)
VOCAB_INDEX = {label: index for index, label in enumerate(VOCAB)}


def paint(text: str, code: str, enabled: bool) -> str:
    if not enabled or not text:
        return text
    return f"\033[{code}m{text}\033[0m"


def banner(rows: list[tuple[str, str]], color: bool) -> str:
    width = 46
    rule = "═" * width
    body = [paint("╔" + rule + "╗", "36", color)]
    for text, code in rows:
        shown = text[:width].ljust(width)
        body.append(paint("║", "36", color) + paint(shown, code, color) + paint("║", "36", color))
    body.append(paint("╚" + rule + "╝", "36", color))
    return "\n".join(body) + "\n"


def aead():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    except ImportError as error:
        raise SystemExit("для --key нужен пакет cryptography: pip install cryptography") from error
    return ChaCha20Poly1305


def derive_key(passphrase: str) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), b"dnscc-v1", 20000, dklen=32)


def seal_frame(name: str, text: str, key: bytes | None) -> bytes:
    raw = f"{name}\n{text}".encode("utf-8")
    if key is None:
        return b"\x00" + raw
    nonce = os.urandom(12)
    token = aead()(key).encrypt(nonce, raw, AAD)
    return b"\x01" + nonce + token


def open_frame(blob: bytes, key: bytes | None) -> tuple[str, str] | None:
    try:
        if not blob:
            return None
        if blob[0] == 0:
            if key is not None:
                return None
            plain = blob[1:]
        elif blob[0] == 1 and key is not None and len(blob) >= 29:
            plain = aead()(key).decrypt(blob[1:13], blob[13:], AAD)
        else:
            return None
        text = plain.decode("utf-8")
    except Exception:
        return None
    if "\n" not in text:
        return None
    who, line = text.split("\n", 1)
    return who, line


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
        if offset + length > len(packet):
            raise ValueError("обрезанная DNS-метка")
        labels.append(packet[offset : offset + length].decode("ascii"))
        offset += length
        hops += 1
        if hops > 16:
            raise ValueError("слишком длинное DNS-имя")


def build_query(qname: str, ident: int) -> bytes:
    header = struct.pack("!HHHHHH", ident & 0xFFFF, 0x0100, 1, 0, 0, 1)
    question = encode_name(qname) + struct.pack("!HH", 1, 1)
    # OPT, the extra record a stub resolver usually adds.
    opt = b"\x00" + struct.pack("!HHIH", 41, 1232, 0, 0)
    return header + question + opt


def build_reply(query: bytes) -> bytes:
    if len(query) < 12:
        raise ValueError("короткий запрос")
    end = 12
    while end < len(query) and query[end] != 0:
        end += query[end] + 1
    end += 1
    question = query[12 : end + 4]
    header = query[:2] + b"\x84\x00" + b"\x00\x01\x00\x01" + b"\x00\x00\x00\x00"
    answer = b"\xc0\x0c" + b"\x00\x01\x00\x01" + (300).to_bytes(4, "big") + b"\x00\x04" + bytes([127, 0, 0, 1])
    return header + question + answer


def to_bits(data: bytes) -> list[int]:
    bits: list[int] = []
    for byte in data:
        for shift in range(7, -1, -1):
            bits.append((byte >> shift) & 1)
    return bits


def bits_to_bytes(bits: list[int]) -> bytes:
    raw = bytearray()
    for index in range(0, len(bits) - 7, 8):
        value = 0
        for bit in bits[index : index + 8]:
            value = (value << 1) | bit
        raw.append(value)
    return bytes(raw)


def qnames_for(name: str, text: str, key: bytes | None) -> list[str]:
    frame = seal_frame(name, text, key)
    if len(frame) > MAX_FRAME:
        raise ValueError("сообщение слишком длинное для этого lab-канала")
    bits = to_bits(struct.pack("!H", len(frame)) + frame)
    while len(bits) % 5:
        bits.append(0)
    names = ["www.ch.lab"]
    for index in range(0, len(bits), 5):
        value = 0
        for bit in bits[index : index + 5]:
            value = (value << 1) | bit
        names.append(f"{VOCAB[value]}.ch.lab")
    names.append("api.ch.lab")
    return names


def classify(qname: str) -> tuple | None:
    labels = qname.lower().rstrip(".").split(".")
    if len(labels) != 3 or tuple(labels[-2:]) != ZONE:
        return None
    host = labels[0]
    if host == "www":
        return ("start",)
    if host == "api":
        return ("end",)
    index = VOCAB_INDEX.get(host)
    if index is None:
        return None
    return ("bits", index)


class Inbox:
    def __init__(self, key: bytes | None) -> None:
        self.key = key
        self.bits: dict[str, list[int]] = {}

    def push(self, addr: str, item: tuple) -> str | None:
        if item[0] == "start":
            self.bits[addr] = []
            return None
        if item[0] == "bits":
            buf = self.bits.get(addr)
            if buf is None:
                return None
            value = item[1]
            for shift in range(4, -1, -1):
                buf.append((value >> shift) & 1)
            return None
        if item[0] != "end":
            return None
        bits = self.bits.pop(addr, None)
        if not bits or len(bits) < 16:
            return None
        length = 0
        for bit in bits[:16]:
            length = (length << 1) | bit
        if length <= 0 or length > MAX_FRAME or len(bits) < 16 + length * 8:
            return None
        opened = open_frame(bits_to_bytes(bits[16 : 16 + length * 8]), self.key)
        if opened is None:
            return None
        who, line = opened
        stamp = time.strftime("%H:%M:%S")
        return f"{stamp}  {who}: {line}"


def serve(bind: str, port: int, key: bytes | None, color: bool) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.bind((bind, port))
    except OSError as exc:
        raise SystemExit(f"не удалось занять {bind}:{port}: {exc}") from exc
    cipher = "payload encryption: on" if key else "payload encryption: off"
    print(
        banner(
            [
                ("  ◆  DNSCC recv", "1;36"),
                ("  ordinary names under ch.lab", "36"),
                ("", ""),
                (f"  listen {bind}:{port}", ""),
                (f"  {cipher}", "32" if key else "2"),
                ("  Ctrl-C to quit", ""),
            ],
            color,
        ),
        end="",
        flush=True,
    )
    inbox = Inbox(key)
    try:
        while True:
            data, addr = sock.recvfrom(512)
            try:
                qname, _end = decode_name(data, 12)
                item = classify(qname)
                if item:
                    line = inbox.push(addr[0], item)
                    if line:
                        print(line, flush=True)
                sock.sendto(build_reply(data), addr)
            except (ValueError, IndexError, UnicodeError):
                continue
    except KeyboardInterrupt:
        print()
    finally:
        sock.close()


def transmit(server: str, port: int, name: str, text: str, key: bytes | None, color: bool) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(1.5)
    try:
        for index, qname in enumerate(qnames_for(name, text, key)):
            if index:
                time.sleep(random.uniform(PACE_LO, PACE_HI))
            query = build_query(qname, random.randrange(1, 65536))
            sock.sendto(query, (server, port))
            try:
                reply, _addr = sock.recvfrom(512)
            except socket.timeout:
                raise SystemExit(f"нет ответа от {server}:{port} — recv запущен?") from None
            if len(reply) < 12 or reply[:2] != query[:2]:
                raise SystemExit(f"странный ответ от {server}:{port}")
    finally:
        sock.close()
    print(paint("✓", "32", color), flush=True)


def send_loop(server: str, port: int, name: str, message: str | None, key: bytes | None, color: bool) -> None:
    cipher = "payload encryption: on" if key else "payload encryption: off"
    print(
        banner(
            [
                ("  ◆  DNSCC send", "1;36"),
                ("  www, cdn, mail, docs, api", "36"),
                ("", ""),
                (f'  chatting as "{name}"', "37"),
                (f"  server {server}:{port}", ""),
                (f"  {cipher}", "32" if key else "2"),
                ("  type a line, Ctrl-D to quit", ""),
            ],
            color,
        ),
        end="",
        flush=True,
    )
    if message is not None:
        text = " ".join(message.split())
        if not text:
            raise SystemExit("пустое сообщение")
        transmit(server, port, name, text, key, color)
        return
    prompt = paint("> ", "36", color)
    try:
        while True:
            try:
                line = input(prompt)
            except EOFError:
                print()
                return
            text = " ".join(line.split())
            if text:
                transmit(server, port, name, text, key, color)
    except KeyboardInterrupt:
        print()


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="dnsCC.py",
        description="Lab DNS channel. Hidden line in a run of ordinary hostnames.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)
    recv_p = sub.add_parser("recv", help="поднять lab DNS и печатать входящие")
    recv_p.add_argument("--bind", default="127.0.0.1")
    recv_p.add_argument("--port", type=int, default=5353)
    recv_p.add_argument("--key", default="")
    send_p = sub.add_parser("send", help="отправить строку DNS-запросами")
    send_p.add_argument("--server", required=True)
    send_p.add_argument("--port", type=int, default=5353)
    send_p.add_argument("--name", default="anon")
    send_p.add_argument("--message", help="если не задано — приглашение >")
    send_p.add_argument("--key", default="")
    args = parser.parse_args()
    color = sys.stdout.isatty()
    key = derive_key(args.key) if args.key else None
    if args.cmd == "recv":
        serve(args.bind, args.port, key, color)
        return
    nick = args.name.replace("\n", " ").strip() or "anon"
    send_loop(args.server, args.port, nick, args.message, key, color)


if __name__ == "__main__":
    main()
