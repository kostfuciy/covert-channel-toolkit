#!/usr/bin/env python3
"""Lab chat inside ICMP echo requests.

Each echo is 56 bytes, the same shape as a default Linux ping: a little-endian
timeval, then the usual buf[i] = i tail. There is no text marker. The line is
split into 16-bit words and stored in the microseconds of that timeval, which
ping already fills in. Words go out about one second apart. The identifier is
the process id and the sequence counts up for the whole run. --key seals the
line with ChaCha20-Poly1305.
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

KIND_MSG = 0
KIND_ACK = 1
PAYLOAD = 56
PACE_LO = 0.90
PACE_HI = 1.10
ACK_WAIT = 2.5
AAD = b"icmpcc-msg"
MAX_FRAME = 400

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


def ping_body(kind: int, word: int) -> bytes:
    """56-byte Linux ping body. The channel word sits in a legal usec."""
    usec = ((kind & 1) << 16) | (word & 0xFFFF)
    if usec >= 1_000_000:
        raise ValueError("usec does not fit a timeval")
    buf = bytearray(PAYLOAD)
    buf[0:8] = struct.pack("<Q", int(time.time()))
    buf[8:16] = struct.pack("<Q", usec)
    for index in range(16, PAYLOAD):
        buf[index] = index
    return bytes(buf)


def read_ping(payload: bytes) -> tuple[int, int] | None:
    if len(payload) < PAYLOAD:
        return None
    if any(payload[index] != index for index in range(16, PAYLOAD)):
        return None
    usec = struct.unpack("<Q", payload[8:16])[0]
    if usec > 0x1FFFF:
        return None
    return (usec >> 16) & 1, usec & 0xFFFF


def frame_words(name: str, text: str, key: bytes | None) -> tuple[int, list[int]]:
    blob = seal_text(name, text, key)
    msg_id = random.randrange(1, 65536)
    frame = struct.pack("!HH", msg_id, len(blob)) + blob
    if len(frame) > MAX_FRAME:
        raise ValueError("message is too long")
    raw = frame if len(frame) % 2 == 0 else frame + b"\x00"
    words = [len(frame)]
    for index in range(0, len(raw), 2):
        words.append(int.from_bytes(raw[index : index + 2], "big"))
    return msg_id, words


def take_frame(words: list[int]) -> tuple[int, bytes] | None:
    if not words or words[0] <= 0 or words[0] > MAX_FRAME:
        return None
    need = 1 + (words[0] + 1) // 2
    if len(words) < need:
        return None
    if len(words) > need:
        return None
    raw = b"".join(word.to_bytes(2, "big") for word in words[1:])
    frame = raw[: words[0]]
    if len(frame) < 4:
        return None
    msg_id, blen = struct.unpack("!HH", frame[:4])
    if blen != len(frame) - 4 or msg_id == 0:
        return None
    return msg_id, frame[4 : 4 + blen]


def parse_ipv4_icmp(packet: bytes) -> tuple[str, int, int, int, bytes] | None:
    if len(packet) < 28 or (packet[0] >> 4) != 4:
        return None
    ihl = (packet[0] & 0x0F) * 4
    if packet[9] != 1 or len(packet) < ihl + 8:
        return None
    src = socket.inet_ntoa(packet[12:16])
    typ, _code, _chk, ident, seq = struct.unpack("!BBHHH", packet[ihl : ihl + 8])
    return src, typ, ident, seq, packet[ihl + 8 :]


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


def seal_text(name: str, text: str, key: bytes | None) -> bytes:
    raw = f"{name}\n{text}".encode("utf-8")
    if key is None:
        return b"\x00" + raw
    nonce = os.urandom(12)
    token = aead()(key).encrypt(nonce, raw, AAD)
    return b"\x01" + nonce + token


def open_text(blob: bytes, key: bytes | None) -> tuple[str, str] | None:
    if not blob:
        return None
    try:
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
        self.streams: dict[tuple[str, int], list[int]] = {}
        self.stop = threading.Event()

    def next_seq(self) -> int:
        seq = self.icmp_seq & 0xFFFF
        self.icmp_seq += 1
        return seq

    def send_word(self, kind: int, word: int) -> None:
        packet = build_echo(self.ident, self.next_seq(), ping_body(kind, word))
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
            got = read_ping(payload)
            if not got:
                continue
            kind, word = got
            if kind == KIND_ACK:
                event = self.pending.get(word)
                if event:
                    event.set()
                continue
            if kind != KIND_MSG:
                continue
            key = (src, ident)
            with self.lock:
                buf = self.streams.setdefault(key, [])
                buf.append(word)
                if not buf or buf[0] <= 0 or buf[0] > MAX_FRAME:
                    self.streams.pop(key, None)
                    continue
                need = 1 + (buf[0] + 1) // 2
                if len(buf) < need:
                    continue
                taken = take_frame(buf)
                self.streams.pop(key, None)
            if not taken:
                continue
            msg_id, blob = taken
            opened = open_text(blob, self.key)
            if opened is None:
                continue
            who, text = opened
            stamp = time.strftime("%H:%M:%S")
            line = (
                f"{paint(stamp, '2', self.color)}  {paint(who, '33', self.color)}: {text}\n"
                f"{paint('>', '36', self.color)} "
            )
            write_out(f"\r\033[K{line}")
            try:
                self.send_word(KIND_ACK, msg_id)
            except OSError:
                pass

    def send_line(self, text: str) -> None:
        try:
            msg_id, words = frame_words(self.name, text, self.key)
        except ValueError as exc:
            write_out(paint(f"✗ ({exc})\n", "31", self.color))
            return
        event = threading.Event()
        self.pending[msg_id] = event
        try:
            for index, word in enumerate(words):
                if index:
                    pace()
                self.send_word(KIND_MSG, word)
        except OSError as exc:
            write_out(paint(f"✗ ({exc})\n", "31", self.color))
            self.pending.pop(msg_id, None)
            return
        mark = "✓\n" if event.wait(ACK_WAIT) else "✗ (no reply)\n"
        write_out(paint(mark, "32" if mark.startswith("✓") else "31", self.color))
        self.pending.pop(msg_id, None)

    def close(self) -> None:
        self.stop.set()
        self.sock.close()


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="icmpCC.py",
        description="ICMP lab chat. Echo data is a 56-byte ping body, paced about once a second.",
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
                ("  56-byte ping body, about 1s apart", "36"),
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
