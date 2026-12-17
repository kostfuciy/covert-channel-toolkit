#!/usr/bin/env python3
"""Lab chat inside ICMP echo requests.

Each echo is 56 bytes, the same size as a default Linux ping. The first
16 bytes are a little-endian timeval, as iputils writes it, and the unused
tail is the usual incrementing pattern. The line is split across as many
echoes as it needs. The gap between them is about one second, like ping
without -i. The identifier is the process id and the sequence counts up
for the whole run. --key seals the line with ChaCha20-Poly1305.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import random
import socket
import struct
import sys
import threading
import time

MAGIC = b"ICCL"
KIND_MSG = 1
KIND_ACK = 2
PAYLOAD = 56
STAMP = 16
NAME_ROOM = 12
DATA_AT = 40
DATA_ROOM = PAYLOAD - DATA_AT
PACE_LO = 0.90
PACE_HI = 1.10
ACK_WAIT = 2.5
AAD = b"icmpcc-msg"

print_lock = threading.Lock()


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for index in range(0, len(data), 2):
        total += (data[index] << 8) + data[index + 1]
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_echo(ident: int, seq: int, payload: bytes) -> bytes:
    if len(payload) != PAYLOAD:
        raise ValueError(f"echo data must be {PAYLOAD} bytes")
    head = struct.pack("!BBHHH", 8, 0, 0, ident & 0xFFFF, seq & 0xFFFF)
    chk = checksum(head + payload)
    head = struct.pack("!BBHHH", 8, 0, chk, ident & 0xFFFF, seq & 0xFFFF)
    return head + payload


def blank_ping() -> bytearray:
    """56-byte Linux ping body: 16-byte timeval, then buf[i] = i."""
    buf = bytearray(PAYLOAD)
    now = time.time()
    buf[0:8] = struct.pack("<Q", int(now))
    buf[8:16] = struct.pack("<Q", int((now % 1) * 1_000_000))
    for index in range(STAMP, PAYLOAD):
        buf[index] = index
    return buf


def build_payload(kind: int, seq: int, index: int, total: int, name: str, data: bytes) -> bytes:
    raw_name = name.encode("utf-8")[:NAME_ROOM]
    if len(data) > DATA_ROOM:
        raise ValueError("chunk is larger than a ping payload")
    buf = blank_ping()
    buf[STAMP : STAMP + 4] = MAGIC
    buf[20] = kind
    buf[21] = index & 0xFF
    buf[22] = total & 0xFF
    buf[23] = len(raw_name)
    buf[24 : 24 + NAME_ROOM] = raw_name.ljust(NAME_ROOM, b"\x00")
    struct.pack_into("!HH", buf, 36, seq & 0xFFFF, len(data))
    buf[DATA_AT : DATA_AT + len(data)] = data
    return bytes(buf)


def parse_payload(payload: bytes) -> dict | None:
    if len(payload) < PAYLOAD or payload[STAMP : STAMP + 4] != MAGIC:
        return None
    name_len = payload[23]
    if name_len > NAME_ROOM:
        return None
    seq, data_len = struct.unpack("!HH", payload[36:DATA_AT])
    if data_len > DATA_ROOM:
        return None
    try:
        name = payload[24 : 24 + name_len].decode("utf-8")
    except UnicodeDecodeError:
        return None
    return {
        "kind": payload[20],
        "index": payload[21],
        "total": payload[22],
        "name": name,
        "seq": seq,
        "data": bytes(payload[DATA_AT : DATA_AT + data_len]),
    }


def parse_ipv4_icmp(packet: bytes) -> tuple[str, int, int, int, bytes] | None:
    if len(packet) < 28 or (packet[0] >> 4) != 4:
        return None
    ihl = (packet[0] & 0x0F) * 4
    if packet[9] != 1 or len(packet) < ihl + 8:
        return None
    src = socket.inet_ntoa(packet[12:16])
    typ, _code, _chk, ident, seq = struct.unpack("!BBHHH", packet[ihl : ihl + 8])
    return src, typ, ident, seq, packet[ihl + 8 :]


def chunks(blob: bytes) -> list[bytes]:
    if not blob:
        return [b""]
    return [blob[index : index + DATA_ROOM] for index in range(0, len(blob), DATA_ROOM)]


def pace() -> None:
    time.sleep(random.uniform(PACE_LO, PACE_HI))


def aead():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    except ImportError as error:
        raise SystemExit("для --key нужен пакет cryptography: pip install cryptography") from error
    return ChaCha20Poly1305


def derive_key(passphrase: str) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), b"icmpcc-v1", 20000, dklen=32)


def seal_text(text: str, key: bytes | None) -> bytes:
    raw = text.encode("utf-8")
    if key is None:
        return b"\x00" + raw
    nonce = os.urandom(12)
    token = aead()(key).encrypt(nonce, raw, AAD)
    return b"\x01" + nonce + token


def open_text(blob: bytes, key: bytes | None) -> str | None:
    if not blob:
        return None
    try:
        if blob[0] == 0:
            if key is not None:
                return None
            return blob[1:].decode("utf-8")
        if blob[0] != 1 or key is None or len(blob) < 29:
            return None
        return aead()(key).decrypt(blob[1:13], blob[13:], AAD).decode("utf-8")
    except Exception:
        return None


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


def write_out(text: str) -> None:
    with print_lock:
        sys.stdout.write(text)
        sys.stdout.flush()


class Chat:
    def __init__(self, peer: str, name: str, key: bytes | None, color: bool) -> None:
        self.peer = peer
        self.name = name
        self.key = key
        self.color = color
        self.ident = os.getpid() & 0xFFFF or 1
        self.icmp_seq = 0
        self.msg_seq = 1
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
        self.bufs: dict[tuple[str, int], dict] = {}
        self.stop = threading.Event()

    def next_seq(self) -> int:
        seq = self.icmp_seq & 0xFFFF
        self.icmp_seq += 1
        return seq

    def next_msg(self) -> int:
        seq = self.msg_seq & 0xFFFF or 1
        self.msg_seq += 1
        return seq

    def send_payload(self, kind: int, msg_seq: int, index: int, total: int, data: bytes) -> None:
        packet = build_echo(
            self.ident,
            self.next_seq(),
            build_payload(kind, msg_seq, index, total, self.name, data),
        )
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
            src, typ, ident, _icmp_seq, payload = parsed
            if typ != 8 or ident == self.ident or src != self.peer:
                continue
            got = parse_payload(payload)
            if not got:
                continue
            if got["kind"] == KIND_ACK:
                event = self.pending.get(got["seq"])
                if event:
                    event.set()
                continue
            if got["kind"] != KIND_MSG or got["total"] == 0:
                continue
            key = (src, got["seq"])
            with self.lock:
                buf = self.bufs.get(key)
                if buf is None or buf["total"] != got["total"]:
                    buf = {"total": got["total"], "parts": {}, "name": got["name"]}
                    self.bufs[key] = buf
                buf["parts"][got["index"]] = got["data"]
                ready = len(buf["parts"]) == buf["total"] and all(i in buf["parts"] for i in range(buf["total"]))
                if ready:
                    blob = b"".join(buf["parts"][i] for i in range(buf["total"]))
                    name = buf["name"]
                    seq = got["seq"]
                    del self.bufs[key]
                else:
                    blob = b""
            if not ready:
                continue
            text = open_text(blob, self.key)
            if text is None:
                continue
            stamp = time.strftime("%H:%M:%S")
            line = (
                f"{paint(stamp, '2', self.color)}  {paint(name, '33', self.color)}: {text}\n"
                f"{paint('>', '36', self.color)} "
            )
            write_out(f"\r\033[K{line}")
            try:
                self.send_payload(KIND_ACK, seq, 0, 1, b"")
            except OSError:
                pass

    def send_line(self, text: str) -> None:
        try:
            blob = seal_text(text, self.key)
            parts = chunks(blob)
        except ValueError as exc:
            write_out(paint(f"✗ ({exc})\n", "31", self.color))
            return
        if len(parts) > 255:
            write_out(paint("✗ (message is too long)\n", "31", self.color))
            return
        seq = self.next_msg()
        event = threading.Event()
        self.pending[seq] = event
        try:
            for index, piece in enumerate(parts):
                if index:
                    pace()
                self.send_payload(KIND_MSG, seq, index, len(parts), piece)
        except OSError as exc:
            write_out(paint(f"✗ ({exc})\n", "31", self.color))
            self.pending.pop(seq, None)
            return
        mark = "✓\n" if event.wait(ACK_WAIT) else "✗ (no reply)\n"
        write_out(paint(mark, "32" if mark.startswith("✓") else "31", self.color))
        self.pending.pop(seq, None)

    def close(self) -> None:
        self.stop.set()
        self.sock.close()


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="icmpCC.py",
        description="ICMP lab chat. Echo data is 56 bytes, paced about once a second.",
        usage="icmpCC.py --peer <ip> [--name <nick>] [--key <passphrase>]",
    )
    parser.add_argument("--peer", required=True, help="IP собеседника")
    parser.add_argument("--name", default="anon", help="имя в строке чата")
    parser.add_argument("--key", default="", help="пароль; ChaCha20-Poly1305 только для текста строки")
    args = parser.parse_args()
    nick = args.name.replace("\n", " ").strip() or "anon"
    color = sys.stdout.isatty()
    key = derive_key(args.key) if args.key else None
    chat = Chat(args.peer, nick, key, color)
    cipher = "payload encryption: on" if key else "payload encryption: off"
    write_out(
        banner(
            [
                ("  ◆  ICMPCC", "1;36"),
                ("  56-byte echo, about 1s apart", "36"),
                ("", ""),
                (f'  chatting as "{nick}"', "37"),
                (f"  peer {args.peer}", ""),
                (f"  {cipher}", "32" if key else "2"),
                ("  type a line, Ctrl-D to quit", ""),
            ],
            color,
        )
    )
    threading.Thread(target=chat.loop_recv, daemon=True).start()
    prompt = paint("> ", "36", color)
    try:
        while True:
            try:
                line = input(prompt)
            except EOFError:
                write_out("\n")
                break
            text = " ".join(line.split())
            if text:
                chat.send_line(text)
    except KeyboardInterrupt:
        write_out("\n")
    finally:
        chat.close()


if __name__ == "__main__":
    main()
