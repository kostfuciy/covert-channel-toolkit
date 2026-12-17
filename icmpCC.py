#!/usr/bin/env python3
"""Lab chat inside ICMP echo requests.

Each echo is 56 bytes, the same shape as a default Linux ping: a little-endian
timeval, then the usual buf[i] = i tail. There is no text marker. The line is
split into 16-bit words and stored in the microseconds of that timeval.
Direct mode talks to one peer; a kernel echo reply is the delivery tick.
Relay mode joins a room: clients poll about once a second and the relay
returns queued words as echo replies. --key seals the line with
ChaCha20-Poly1305.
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

OP_MSG = 0
OP_POLL = 1
OP_JOIN = 2
PAYLOAD = 56
PACE_LO = 0.90
PACE_HI = 1.10
ACK_WAIT = 2.5
POLL_EVERY = 1.0
AAD = b"icmpcc-msg"
MAX_FRAME = 1000

print_lock = threading.Lock()


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for index in range(0, len(data), 2):
        total += (data[index] << 8) + data[index + 1]
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_icmp(typ: int, ident: int, seq: int, payload: bytes) -> bytes:
    if len(payload) != PAYLOAD:
        raise ValueError(f"echo data must be {PAYLOAD} bytes")
    head = struct.pack("!BBHHH", typ & 0xFF, 0, 0, ident & 0xFFFF, seq & 0xFFFF)
    chk = checksum(head + payload)
    head = struct.pack("!BBHHH", typ & 0xFF, 0, chk, ident & 0xFFFF, seq & 0xFFFF)
    return head + payload


def build_echo(ident: int, seq: int, payload: bytes) -> bytes:
    return build_icmp(8, ident, seq, payload)


def ping_body(op: int, word: int) -> bytes:
    """56-byte Linux ping body. The channel word sits in a legal usec."""
    usec = ((op & 0xF) << 16) | (word & 0xFFFF)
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
    if usec >= 1_000_000:
        return None
    op = (usec >> 16) & 0xF
    if op > 14:
        return None
    return op, usec & 0xFFFF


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


def valid_room(room: str) -> bool:
    if not 1 <= len(room) <= 32:
        return False
    return all(ch.isalnum() or ch in "_.-" for ch in room)


def room_words(room: str) -> list[int]:
    raw = room.encode("utf-8")
    frame = struct.pack("!H", len(raw)) + raw
    padded = frame if len(frame) % 2 == 0 else frame + b"\x00"
    words = [len(frame)]
    for index in range(0, len(padded), 2):
        words.append(int.from_bytes(padded[index : index + 2], "big"))
    return words


def take_room(words: list[int]) -> str | None:
    """None while the join is still short. Empty string if it cannot be a room."""
    if not words or words[0] <= 0 or words[0] > 64:
        return ""
    need = 1 + (words[0] + 1) // 2
    if len(words) < need:
        return None
    raw = b"".join(word.to_bytes(2, "big") for word in words[1:])
    frame = raw[: words[0]]
    if len(frame) < 2:
        return ""
    length = int.from_bytes(frame[:2], "big")
    if length != len(frame) - 2:
        return ""
    try:
        room = frame[2:].decode("utf-8")
    except UnicodeDecodeError:
        return ""
    if not valid_room(room):
        return ""
    return room


def guess_ip() -> str:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("192.0.2.1", 1))
        return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        sock.close()


def open_icmp_socket() -> tuple[socket.socket, bool]:
    """Return (socket, send_only). send_only uses an unprivileged ICMP socket."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        sock.settimeout(0.4)
        return sock, False
    except PermissionError:
        pass
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
        sock.settimeout(0.4)
        return sock, True
    except PermissionError as exc:
        raise SystemExit(
            "нет прав на ICMP. Запустите от root или с CAP_NET_RAW:\n"
            "  sudo python3 icmpCC.py --peer <ip> --name <имя>\n"
            "  sudo python3 icmpCC.py --relay <ip> --name <имя>"
        ) from exc


def parse_icmp_any(packet: bytes, addr: tuple) -> tuple[str, int, int, int, bytes] | None:
    parsed = parse_ipv4_icmp(packet)
    if parsed:
        return parsed
    if len(packet) < 8:
        return None
    typ, _code, _chk, ident, seq = struct.unpack("!BBHHH", packet[:8])
    src = addr[0] if addr else ""
    return src, typ, ident, seq, packet[8:]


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
    def __init__(
        self,
        peer: str,
        name: str,
        key: bytes | None,
        color: bool,
        relay: bool,
        room: str,
        verbose: bool,
    ) -> None:
        self.peer = peer
        self.name = name
        self.key = key
        self.color = color
        self.relay = relay
        self.room = room
        self.verbose = verbose
        self.ident = os.getpid() & 0xFFFF or 1
        self.icmp_seq = 0
        self.sock, self.send_only = open_icmp_socket()
        self.lock = threading.Lock()
        self.ack_left: set[int] = set()
        self.sent: dict[int, bytes] = {}
        self.streams: dict[tuple[str, int], list[int]] = {}
        self.stop = threading.Event()

    def next_seq(self) -> int:
        seq = self.icmp_seq & 0xFFFF
        self.icmp_seq += 1
        return seq

    def send_word(self, op: int, word: int) -> int:
        seq = self.next_seq()
        payload = ping_body(op, word)
        packet = build_echo(self.ident, seq, payload)
        with self.lock:
            self.sent[seq] = payload
            self.ack_left.add(seq)
            if len(self.sent) > 64:
                oldest = sorted(self.sent)[:-64]
                for item in oldest:
                    self.sent.pop(item, None)
                    self.ack_left.discard(item)
            self.sock.sendto(packet, (self.peer, 0))
        return seq

    def wait_seqs(self, seqs: list[int]) -> bool:
        deadline = time.time() + ACK_WAIT
        while time.time() < deadline:
            with self.lock:
                if all(seq not in self.ack_left for seq in seqs):
                    return True
            time.sleep(0.05)
        with self.lock:
            return all(seq not in self.ack_left for seq in seqs)

    def deliver(self, op: int, words: list[int], gap: float) -> bool:
        seqs: list[int] = []
        try:
            for index, word in enumerate(words):
                if index and gap:
                    time.sleep(gap)
                seqs.append(self.send_word(op, word))
        except OSError as exc:
            write_out(paint(f"✗ ({exc})\n", "31", self.color))
            return False
        if self.wait_seqs(seqs):
            return True
        with self.lock:
            missing = [index for index, seq in enumerate(seqs) if seq in self.ack_left]
            for seq in seqs:
                self.ack_left.discard(seq)
        if not missing:
            return True
        retry: list[int] = []
        try:
            for index in missing:
                if gap:
                    time.sleep(gap)
                retry.append(self.send_word(op, words[index]))
        except OSError as exc:
            write_out(paint(f"✗ ({exc})\n", "31", self.color))
            return False
        return self.wait_seqs(retry)

    def _push_word(self, src: str, ident: int, word: int) -> None:
        key = (src, ident)
        with self.lock:
            buf = self.streams.setdefault(key, [])
            buf.append(word)
            if not buf or buf[0] <= 0 or buf[0] > MAX_FRAME:
                self.streams.pop(key, None)
                return
            need = 1 + (buf[0] + 1) // 2
            if len(buf) < need:
                return
            taken = take_frame(buf)
            self.streams.pop(key, None)
        if not taken:
            return
        _msg_id, blob = taken
        opened = open_text(blob, self.key)
        if opened is None:
            return
        who, text = opened
        stamp = time.strftime("%H:%M:%S")
        line = (
            f"{paint(stamp, '2', self.color)}  {paint(who, '33', self.color)}: {text}\n"
            f"{paint('>', '36', self.color)} "
        )
        write_out(f"\r\033[K{line}")

    def _on_reply(self, seq: int, payload: bytes) -> None:
        with self.lock:
            sent = self.sent.get(seq)
        if sent is not None and payload[: len(sent)] == sent:
            with self.lock:
                self.ack_left.discard(seq)
            return
        if not self.relay:
            return
        got = read_ping(payload)
        if not got or got[0] != OP_MSG:
            return
        self._push_word(self.peer, self.ident, got[1])

    def loop_recv(self) -> None:
        while not self.stop.is_set():
            try:
                packet, addr = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                return
            parsed = parse_icmp_any(packet, addr)
            if not parsed:
                continue
            src, typ, ident, seq, payload = parsed
            if src != self.peer:
                continue
            if typ == 0 and ident == self.ident:
                self._on_reply(seq, payload)
                continue
            if self.relay or self.send_only or typ != 8 or ident == self.ident:
                continue
            got = read_ping(payload)
            if not got or got[0] != OP_MSG:
                continue
            self._push_word(src, ident, got[1])

    def loop_poll(self) -> None:
        while not self.stop.wait(POLL_EVERY):
            try:
                self.send_word(OP_POLL, 0)
            except OSError:
                return
            if self.verbose:
                print("poll", file=sys.stderr, flush=True)

    def send_line(self, text: str) -> None:
        try:
            _msg_id, words = frame_words(self.name, text, self.key)
        except ValueError as exc:
            write_out(paint(f"✗ ({exc})\n", "31", self.color))
            return
        gap = random.uniform(PACE_LO, PACE_HI)
        ok = self.deliver(OP_MSG, words, gap)
        mark = "✓\n" if ok else "✗ (no reply)\n"
        write_out(paint(mark, "32" if mark.startswith("✓") else "31", self.color))

    def close(self) -> None:
        self.stop.set()
        self.sock.close()


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="icmpCC.py",
        description="ICMP lab chat. Direct peer, or a room through icmpCCrelay.py.",
        usage="icmpCC.py (--peer <ip> | --relay <ip>) [--name <nick>] [--room <name>] [--key <passphrase>]",
    )
    parser.add_argument("--peer", default="", help="IP собеседника, прямой режим")
    parser.add_argument("--relay", default="", help="IP relay для комнаты")
    parser.add_argument("--name", default="anon", help="имя в строке чата")
    parser.add_argument("--room", default="lobby", help="комната в режиме relay")
    parser.add_argument("--key", default="", help="пароль; ChaCha20-Poly1305 только для текста строки")
    parser.add_argument("--verbose", action="store_true", help="писать опросы relay в stderr")
    args = parser.parse_args()
    if not args.peer and not args.relay:
        parser.error("нужен --peer или --relay")
    if args.peer and args.relay:
        parser.error("--peer и --relay вместе нельзя")
    if not valid_room(args.room):
        parser.error("комната: 1–32 символа, буквы, цифры, . _ -")
    nick = args.name.replace("\n", " ").strip() or "anon"
    color = sys.stdout.isatty()
    key = derive_key(args.key) if args.key else None
    remote = args.relay or args.peer
    chat = Chat(remote, nick, key, color, bool(args.relay), args.room, args.verbose)
    cipher = "payload encryption: on" if key else "payload encryption: off"
    rows: list[tuple[str, str]] = [
        ("  ◆  ICMPCC", "1;36"),
        ("  56-byte ping body, about 1s apart", "36"),
        ("", ""),
        (f'  chatting as "{nick}"', "37"),
    ]
    if args.relay:
        rows.append((f"  via relay {args.relay}", ""))
        rows.append((f"  room    {args.room}", ""))
    else:
        rows.append((f"  peer {args.peer}", ""))
    rows.append((f"  {cipher}", "32" if key else "2"))
    if chat.send_only and not args.relay:
        rows.append(("  send-only: receive needs root", "33"))
    elif chat.send_only:
        rows.append(("  unprivileged icmp, echo replies", "33"))
    rows.append(("  type a line, Ctrl-D to quit", ""))
    write_out(banner(rows, color))
    threading.Thread(target=chat.loop_recv, daemon=True).start()
    if args.relay:
        joined = chat.deliver(OP_JOIN, room_words(args.room), 0.05)
        if not joined:
            write_out(paint("✗ (relay host did not answer the join)\n", "31", color))
        threading.Thread(target=chat.loop_poll, daemon=True).start()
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
