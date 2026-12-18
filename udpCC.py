#!/usr/bin/env python3
"""CutC-chat — terminal chat carried in the pauses between UDP packets.

Direct mode talks to one peer. Relay mode joins a room. --key seals only
the cover packets (ChaCha20-Poly1305). The hidden line is not encrypted:
it is the raw UTF-8 bits, one packet pause per bit. With --key the cover
after the visible line is random text in 80–200 byte UDP payloads.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import secrets
import socket
import sys
import threading
import time

# 0 and 1 are far enough apart for a virtual machine (about 40 ms of slack).
# A gap that is neither bit is longer than bit 1, not shorter: a short sleep
# on a VM stretches into the bit-0 window and would be read as a zero.
# Idle is only a little longer than that pad, and it only ends the frame.
GAP0 = 0.036
GAP1 = 0.120
PAD = 0.200
IDLE = 0.280
MID01 = (GAP0 + GAP1) / 2
MID1PAD = (GAP1 + PAD) / 2
ACK_WAIT = 1.0
KEEPALIVE = 20.0
COVER_LO = 80
COVER_HI = 200
AEAD_OVERHEAD = 29  # 0x02 + 12-byte nonce + 16-byte Poly1305 tag
MARGIN = 4
FILLER = (
    "link is up and the path looks ordinary from this side of the lan. "
    "clocks agree and nothing unusual is sitting in the queue right now. "
    "status nominal, nodes answer, and the next report should look the same. "
)
COVER_ALPHABET = b"abcdefghijklmnopqrstuvwxyz0123456789"

print_lock = threading.Lock()


def normalize(text: str) -> str:
    return " ".join(text.replace("\r", " ").replace("\n", " ").split())


def to_bits(data: bytes) -> list[int]:
    bits: list[int] = []
    for byte in data:
        for shift in range(7, -1, -1):
            bits.append((byte >> shift) & 1)
    return bits


def bits_to_bytes(bits: list[int]) -> bytes:
    usable = len(bits) - (len(bits) % 8)
    raw = bytearray()
    for index in range(0, usable, 8):
        value = 0
        for bit in bits[index : index + 8]:
            value = (value << 1) | bit
        raw.append(value)
    return bytes(raw)


def pack_hidden(text: bytes) -> bytes:
    if not text:
        return b""
    if len(text) > 4096:
        raise ValueError("hidden message is too long")
    return len(text).to_bytes(2, "big") + text


def unpack_hidden(bits: list[int]) -> str:
    raw = bits_to_bytes(bits)
    if len(raw) < 2:
        return ""
    length = int.from_bytes(raw[:2], "big")
    if length <= 0 or length > 4096 or len(raw) < 2 + length:
        return ""
    try:
        return raw[2 : 2 + length].decode("utf-8")
    except UnicodeDecodeError:
        return ""


def classify_gap(gap: float) -> int | None:
    if gap < MID01:
        return 0
    if gap < MID1PAD:
        return 1
    return None


def plan_burst(visible: str, hidden: bytes, key: bytes | None) -> list[tuple[bytes, float | None]]:
    bits = to_bits(hidden)
    encrypted = key is not None
    head_len = len(visible.encode("utf-8")) + 1
    count = max(len(bits) + 1 + (MARGIN if bits else 0), 1)
    sizes = [plain_len(index, encrypted) for index in range(count)]
    while sum(sizes) < head_len:
        sizes.append(plain_len(len(sizes), encrypted))
    blob = cover_source(visible, sum(sizes), auto=encrypted)
    cursor = 0
    planned: list[tuple[bytes, float | None]] = []
    for index, size in enumerate(sizes):
        piece, cursor = take_chunk(blob, cursor, size)
        payload = seal_cover(key, piece) if encrypted else piece
        if encrypted and not (COVER_LO <= len(payload) <= COVER_HI):
            raise ValueError(f"cover packet is {len(payload)} bytes, want {COVER_LO}-{COVER_HI}")
        if index == 0:
            gap = None
        elif index - 1 < len(bits):
            gap = GAP1 if bits[index - 1] else GAP0
        else:
            gap = PAD
        planned.append((payload, gap))
    return planned


def plain_len(index: int, encrypted: bool) -> int:
    span = COVER_HI - COVER_LO + 1
    if encrypted:
        wire = COVER_LO + secrets.randbelow(span)
        return wire - AEAD_OVERHEAD
    wire = COVER_LO + ((index * 37) % span)
    return wire


def random_cover(need: int) -> bytes:
    """Printable cover long enough for every remaining byte of the burst."""
    if need <= 0:
        return b""
    out = bytearray()
    while len(out) < need:
        width = 4 + secrets.randbelow(8)
        word = bytes(COVER_ALPHABET[secrets.randbelow(len(COVER_ALPHABET))] for _ in range(width))
        if out:
            out.append(0x20)
        out.extend(word)
    return bytes(out[:need])


def cover_source(visible: str, need: int, auto: bool) -> bytes:
    raw = bytearray(visible.encode("utf-8") + b"\n")
    if len(raw) >= need:
        return bytes(raw[:need])
    missing = need - len(raw)
    raw.extend(random_cover(missing) if auto else (b" " + FILLER.encode("utf-8")) * (missing // len(FILLER) + 2))
    return bytes(raw[:need])


def split_user_line(line: str) -> tuple[str, str]:
    if "|" not in line:
        return line.strip(), ""
    overt, hidden = line.split("|", 1)
    return overt.strip(), hidden.strip()


def take_chunk(blob: bytes, cursor: int, size: int) -> tuple[bytes, int]:
    piece = bytearray(blob[cursor : cursor + size])
    if len(piece) < size:
        piece.extend(random_cover(size - len(piece) + 8))
        del piece[size:]
    if piece.startswith(b"CUTC") or piece.startswith(b"@"):
        piece[:5] = b"note "
    return bytes(piece), cursor + size


def aead():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    except ImportError as error:
        raise SystemExit("для --key нужен пакет cryptography: pip install cryptography") from error
    return ChaCha20Poly1305


def derive_key(passphrase: str) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), b"cutc-terminal-v1", 20000, dklen=32)


def seal_cover(key: bytes, plain: bytes) -> bytes:
    nonce = os.urandom(12)
    token = aead()(key).encrypt(nonce, plain, b"cutc-cover")
    return b"\x02" + nonce + token


def open_cover(key: bytes | None, payload: bytes) -> bytes | None:
    if key is None:
        return payload
    if len(payload) < 29 or payload[0] != 2:
        return None
    try:
        return aead()(key).decrypt(payload[1:13], payload[13:], b"cutc-cover")
    except Exception:
        return None


def sleep_for(seconds: float) -> None:
    end = time.perf_counter() + seconds
    while True:
        left = end - time.perf_counter()
        if left <= 0:
            return
        time.sleep(left)


def write_out(text: str) -> None:
    with print_lock:
        sys.stdout.write(text)
        sys.stdout.flush()


def paint(text: str, code: str, enabled: bool) -> str:
    if not enabled:
        return text
    return f"\033[{code}m{text}\033[0m"


def banner(lines: list[tuple[str, str]], color: bool) -> str:
    width = 46
    rule = "═" * width
    body = [paint("╔" + rule + "╗", "36", color)]
    for text, code in lines:
        shown = text[:width].ljust(width)
        body.append(paint("║", "36", color) + paint(shown, code, color) + paint("║", "36", color))
    body.append(paint("╚" + rule + "╝", "36", color))
    return "\n".join(body) + "\n"


class Session:
    def __init__(self, sock: socket.socket, accept_ip: str, key: bytes | None, color: bool) -> None:
        self.sock = sock
        self.accept_ip = accept_ip
        self.key = key
        self.color = color
        self.frames: dict[object, dict] = {}
        self.pending: dict[object, str] = {}
        self.lock = threading.Lock()
        self.running = True
        self.ack = threading.Event()
        self.wait_id = ""

    def start(self) -> None:
        threading.Thread(target=self._loop, name="cutc-recv", daemon=True).start()

    def stop(self) -> None:
        self.running = False
        try:
            self.sock.close()
        except OSError:
            pass

    def _loop(self) -> None:
        while self.running:
            try:
                data, addr = self.sock.recvfrom(4096)
            except OSError:
                return
            if addr[0] != self.accept_ip:
                continue
            now = time.perf_counter()
            if data.startswith(b"@") and len(data) > 6 and data[5:6] == b" ":
                key = data[1:5].decode("ascii", "replace")
                payload = data[6:]
                reply = addr
            else:
                key = addr
                payload = data
                reply = addr
            if payload.startswith(b"CUTCID "):
                self.pending[key] = payload[7:].decode("ascii", "replace").strip()
                continue
            if payload.startswith(b"CUTCACK"):
                got = payload[8:].decode("ascii", "replace").strip()
                if got and got == self.wait_id:
                    self.ack.set()
                continue
            if payload.startswith(b"CUTC"):
                continue
            self._push(key, payload, now, reply)

    def _push(self, key: object, payload: bytes, now: float, reply: tuple[str, int]) -> None:
        with self.lock:
            frame = self.frames.get(key)
            if frame is None:
                frame = {
                    "bits": [],
                    "parts": [],
                    "last": None,
                    "timer": None,
                    "msg_id": self.pending.pop(key, ""),
                    "reply": reply,
                }
                self.frames[key] = frame
            elif frame["last"] is not None:
                bit = classify_gap(now - frame["last"])
                if bit is not None:
                    frame["bits"].append(bit)
            frame["last"] = now
            frame["reply"] = reply
            opened = open_cover(self.key, payload)
            if opened is not None:
                frame["parts"].append(opened)
            timer = frame["timer"]
            if timer is not None:
                timer.cancel()
            timer = threading.Timer(IDLE, self._flush, args=(key,))
            timer.daemon = True
            frame["timer"] = timer
            timer.start()

    def _flush(self, key: object) -> None:
        with self.lock:
            frame = self.frames.pop(key, None)
        if not frame:
            return
        msg_id = frame["msg_id"]
        ack = f"CUTCACK {msg_id}".encode() if msg_id else b"CUTCACK"
        try:
            self.sock.sendto(ack, frame["reply"])
        except OSError:
            pass
        hidden = unpack_hidden(frame["bits"])
        blob = b"".join(frame["parts"])
        # Cover is "nick: text\\n" plus filler. Only the line before the
        # newline is the chat message. A later frame that is only filler
        # has no newline and must not be printed.
        if b"\n" not in blob:
            visible = ""
        else:
            visible = blob.split(b"\n", 1)[0].decode("utf-8", "replace").strip()
        if not visible and not hidden:
            return
        clock = time.strftime("%H:%M:%S")
        name, sep, rest = visible.partition(": ")
        if sep:
            shown = f"{paint(clock, '2', self.color)}  {paint(name, '33', self.color)}: {rest}\n"
        elif visible:
            shown = f"{paint(clock, '2', self.color)}  {visible}\n"
        else:
            shown = ""
        if hidden:
            shown += f"         скрыто: {hidden}\n"
        write_out(f"\n{shown}{paint('>', '36', self.color)} ")

    def send_line(self, dest: tuple[str, int], visible: str, hidden: bytes) -> bool:
        msg_id = secrets.token_hex(2)
        self.wait_id = msg_id
        self.ack.clear()
        self.sock.sendto(f"CUTCID {msg_id}".encode(), dest)
        for payload, gap in plan_burst(visible, hidden, self.key):
            if gap is not None:
                sleep_for(gap)
            self.sock.sendto(payload, dest)
        sleep_for(IDLE + 0.04)
        return self.ack.wait(ACK_WAIT)


def valid_room(room: str) -> bool:
    if not 1 <= len(room) <= 32:
        return False
    return all(ch.isalnum() or ch in "_.-" for ch in room)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="cutc.py",
        usage="cutc.py [--peer <ip> | --relay <ip>] [--name <nick>] [--room <name>] [--key <passphrase>]",
    )
    parser.add_argument("--peer", default="", help="peer IP for direct mode")
    parser.add_argument("--relay", default="", help="relay IP for a room")
    parser.add_argument("--name", default="anon")
    parser.add_argument("--room", default="lobby")
    parser.add_argument(
        "--key",
        default="",
        help="passphrase; encrypts cover packets only (ChaCha20-Poly1305) and fills them with random text, 80-200 bytes",
    )
    parser.add_argument("--bind", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=12000)
    parser.add_argument("--peer-port", type=int, default=None, help="peer or relay UDP port")
    parser.add_argument("--verbose", action="store_true", help="log relay keepalives to stderr")
    args = parser.parse_args()
    if not args.peer and not args.relay:
        parser.error("usage: cutc.py [--peer <ip> | --relay <ip>] [--name <nick>] [--room <name>] [--key <passphrase>]")
    if args.peer and args.relay:
        parser.error("cutc.py: --peer and --relay are mutually exclusive; pass only one")
    if not valid_room(args.room):
        parser.error("room must be 1–32 characters: letters, digits, . _ -")
    remote_port = args.peer_port or args.port
    for label, value in (("port", args.port), ("peer-port", remote_port)):
        if not 1 <= value <= 65535:
            parser.error(f"{label} must be from 1 to 65535")
    args.remote_port = remote_port
    return args


def main() -> int:
    args = parse_args()
    nick = args.name.replace("\n", " ").strip() or "anon"
    color = sys.stdout.isatty()
    key = derive_key(args.key) if args.key else None
    remote_ip = args.relay or args.peer
    dest = (remote_ip, args.remote_port)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind((args.bind, args.port))
    except OSError as error:
        print(f"cannot bind {args.bind}:{args.port}: {error}", file=sys.stderr)
        return 1

    session = Session(sock, remote_ip, key, color)
    session.start()

    if args.relay:
        where = f"via relay {args.relay}:{args.remote_port}"
        room_line = f"  room    {args.room}"
        join = f"CUTCJOIN {args.room}".encode()

        def keepalive() -> None:
            while session.running:
                try:
                    sock.sendto(join, dest)
                except OSError:
                    return
                if args.verbose:
                    print("CutC-chat: keepalive sent", file=sys.stderr)
                time.sleep(KEEPALIVE)

        try:
            sock.sendto(join, dest)
        except OSError as error:
            print(f"cannot reach relay: {error}", file=sys.stderr)
            session.stop()
            return 1
        if args.verbose:
            print("CutC-chat: initial keepalive sent", file=sys.stderr)
        threading.Thread(target=keepalive, name="cutc-join", daemon=True).start()
    else:
        where = f"peer {args.peer}:{args.remote_port}"
        room_line = ""

    cipher = "payload encryption: on (random cover)" if key else "payload encryption: off"
    rows = [
        ("  ◆  CUTC-CHAT", "1;36"),
        ("  pauses between UDP packets", "36"),
        ("", ""),
        (f'  chatting as "{nick}"', "37"),
        (f"  {where}", ""),
    ]
    if room_line:
        rows.append((room_line, ""))
    rows.append(("  line    open | hidden", ""))
    rows.append((f"  {cipher}", "32" if key else "2"))
    write_out(banner(rows, color))

    prompt = paint("> ", "36", color)
    try:
        while True:
            line = input(prompt)
            if not line:
                continue
            overt, secret = split_user_line(line)
            if not overt and not secret:
                continue
            visible = f"{nick}: {overt}" if overt else nick
            hidden = pack_hidden(secret.encode("utf-8"))
            try:
                delivered = session.send_line(dest, visible, hidden)
            except ValueError as error:
                write_out(paint(f"✗ ({error})\n", "31", color))
                continue
            except OSError as error:
                write_out(paint(f"✗ ({error})\n", "31", color))
                continue
            mark = "✓\n" if delivered else "✗ (no reply)\n"
            write_out(paint(mark, "32" if delivered else "31", color))
    except (EOFError, KeyboardInterrupt):
        write_out("\n")
        return 0
    finally:
        session.stop()


if __name__ == "__main__":
    sys.exit(main())
