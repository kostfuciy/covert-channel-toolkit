#!/usr/bin/env python3
"""Storage channel in ordinary UNIX modes.

The secret is not the file text. note-00.txt, note-01.txt, ... keep one of
eight modes that ls already shows on a normal tree (644, 664, 755, ...).
Three bits per file. readme.md and status.txt are cover and stay 0644.
--key seals the line with ChaCha20-Poly1305 before those bits are written.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import sys
import time
from pathlib import Path

MODES = (
    0o644,
    0o664,
    0o755,
    0o600,
    0o640,
    0o744,
    0o604,
    0o764,
)
MODE_BITS = {mode: index for index, mode in enumerate(MODES)}
COVER = (
    "status nominal. clocks agree and the notes in this folder are ordinary. "
    "nothing in the file text is the message. the next edit should look the same. "
)
AAD = b"chmodcc-msg"
MARGIN_FILES = 2


def die(message: str) -> None:
    raise SystemExit(message)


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
    return hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), b"chmodcc-v1", 20000, dklen=32)


def seal_frame(name: str, text: str, key: bytes | None) -> bytes:
    raw = f"{name}\n{text}".encode("utf-8")
    if key is None:
        return b"\x00" + raw
    nonce = os.urandom(12)
    token = aead()(key).encrypt(nonce, raw, AAD)
    return b"\x01" + nonce + token


def open_frame(blob: bytes, key: bytes | None) -> tuple[str, str] | None:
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


def modes_for(bits: list[int]) -> list[int]:
    padded = list(bits)
    if len(padded) % 3:
        padded.extend([0] * (3 - len(padded) % 3))
    picked: list[int] = []
    for index in range(0, len(padded), 3):
        value = (padded[index] << 2) | (padded[index + 1] << 1) | padded[index + 2]
        picked.append(MODES[value])
    return picked


def cover_text(need: int, salt: int) -> bytes:
    raw = bytearray()
    step = 0
    while len(raw) < need:
        raw.extend(COVER.encode("utf-8"))
        raw.append(0x20)
        step += 1
        if step > 8:
            break
    raw = raw[:need]
    if salt:
        raw[-1:] = bytes([(raw[-1] + salt) & 0x7F | 0x20])
    return bytes(raw)


def note_name(index: int) -> str:
    return f"note-{index:02d}.txt"


def our_notes(path: Path) -> list[Path]:
    found: list[tuple[int, Path]] = []
    for child in path.iterdir():
        name = child.name
        if child.is_file() and name.startswith("note-") and name.endswith(".txt"):
            tail = name[5:-4]
            if tail.isdigit():
                found.append((int(tail), child))
    return [item[1] for item in sorted(found)]


def ensure_dir(path: Path, need_write: bool) -> None:
    if not path.exists():
        die(f"директория не найдена: {path}")
    if not path.is_dir():
        die(f"это не директория: {path}")
    if need_write and not os.access(path, os.W_OK | os.X_OK):
        die(f"нет прав на запись в {path}")


def clear_ours(path: Path) -> None:
    for child in list(path.iterdir()):
        if not child.is_file():
            continue
        if child.name in {"readme.md", "status.txt"} or child in our_notes(path):
            try:
                child.unlink()
            except OSError as exc:
                die(f"не удалось удалить {child.name}: {exc}")


def write_file(path: Path, text: bytes, mode: int, when: float) -> None:
    path.write_bytes(text)
    os.chmod(path, mode)
    os.utime(path, (when, when))


def send(path: Path, name: str, message: str, key: bytes | None) -> int:
    text = " ".join(message.split())
    if not text:
        die("пустое сообщение")
    frame = seal_frame(name, text, key)
    raw = len(frame).to_bytes(2, "big") + frame
    if len(raw) > 4095:
        die("сообщение слишком длинное для этого lab-канала")
    modes = modes_for(to_bits(raw))
    modes.extend(MODES[(index * 3) % len(MODES)] for index in range(MARGIN_FILES))
    ensure_dir(path, True)
    clear_ours(path)
    now = time.time()
    try:
        write_file(path / "readme.md", cover_text(180, 1), 0o644, now - 2.0)
        write_file(path / "status.txt", cover_text(120, 2), 0o644, now - 1.2)
        for index, mode in enumerate(modes):
            write_file(path / note_name(index), cover_text(96 + (index % 5) * 12, index + 3), mode, now - 0.4 * (len(modes) - index))
    except OSError as exc:
        die(f"не удалось записать файлы: {exc}")
    return len(modes)


def decode(path: Path, key: bytes | None) -> tuple[str, str]:
    ensure_dir(path, False)
    notes = our_notes(path)
    if not notes:
        raise ValueError(f"в {path} нет note-XX.txt — send ещё не запускали")
    bits: list[int] = []
    for note in notes:
        mode = os.stat(note).st_mode & 0o777
        try:
            value = MODE_BITS[mode]
        except KeyError:
            raise ValueError(f"неожиданные права у {note.name}: {oct(mode)}") from None
        bits.extend(((value >> 2) & 1, (value >> 1) & 1, value & 1))
    raw = bits_to_bytes(bits)
    if len(raw) < 2:
        raise ValueError("в правах слишком мало данных")
    length = int.from_bytes(raw[:2], "big")
    blob = raw[2 : 2 + length]
    if len(blob) != length:
        raise ValueError("передача оборвана: не хватает файлов note-XX.txt")
    opened = open_frame(blob, key)
    if opened is None:
        raise ValueError("не удалось прочитать сообщение (другой --key или повреждённые права)")
    return opened


def show(who: str, text: str, color: bool) -> None:
    stamp = time.strftime("%H:%M:%S")
    print(f"{paint(stamp, '2', color)}  {paint(who, '33', color)}: {text}", flush=True)


def watch(path: Path, key: bytes | None, color: bool) -> None:
    print("жду каталог, Ctrl-C чтобы выйти", flush=True)
    previous: tuple | None = None
    shown: tuple[str, str] | None = None
    while True:
        try:
            if path.is_dir():
                snap = tuple(
                    (note.name, os.stat(note).st_mode & 0o777)
                    for note in our_notes(path)
                )
            else:
                snap = tuple()
        except OSError:
            snap = tuple()
        if snap and snap == previous and snap != shown:
            try:
                who, text = decode(path, key)
            except (ValueError, SystemExit):
                who = ""
            else:
                show(who, text, color)
                shown = snap
        else:
            previous = snap
        time.sleep(0.4)


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="chmodCC.py",
        description="Hide a line in ordinary UNIX modes of note-XX.txt.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)
    send_p = sub.add_parser("send", help="записать строку в права файлов")
    send_p.add_argument("--dir", required=True)
    send_p.add_argument("--name", default="anon")
    send_p.add_argument("--message", help="если не задано — приглашение >")
    send_p.add_argument("--key", default="", help="пароль; ChaCha20-Poly1305 для строки")
    recv_p = sub.add_parser("recv", help="прочитать строку из прав файлов")
    recv_p.add_argument("--dir", required=True)
    recv_p.add_argument("--watch", action="store_true", help="печатать новые строки, пока каталог меняется")
    recv_p.add_argument("--key", default="")
    args = parser.parse_args()
    path = Path(args.dir)
    color = sys.stdout.isatty()
    key = derive_key(args.key) if args.key else None
    cipher = "payload encryption: on" if key else "payload encryption: off"
    title = "send" if args.cmd == "send" else "recv"
    print(
        banner(
            [
                (f"  ◆  CHMODCC {title}", "1;36"),
                ("  ordinary modes, 3 bits each", "36"),
                ("", ""),
                (f"  dir {path}", ""),
                (f"  {cipher}", "32" if key else "2"),
            ],
            color,
        ),
        end="",
    )
    if args.cmd == "recv":
        if args.watch:
            try:
                watch(path, key, color)
            except KeyboardInterrupt:
                print()
            return
        try:
            who, text = decode(path, key)
        except ValueError as exc:
            die(str(exc))
        show(who, text, color)
        return

    nick = args.name.replace("\n", " ").strip() or "anon"

    def once(message: str) -> None:
        count = send(path, nick, message, key)
        print(paint(f"✓  {count} notes\n", "32", color), end="", flush=True)

    if args.message is not None:
        once(args.message)
        return
    print("строка уходит в права note-XX.txt, Ctrl-D чтобы выйти", flush=True)
    prompt = paint("> ", "36", color)
    try:
        while True:
            try:
                line = input(prompt)
            except EOFError:
                print()
                return
            if " ".join(line.split()):
                once(line)
    except KeyboardInterrupt:
        print()


if __name__ == "__main__":
    main()
