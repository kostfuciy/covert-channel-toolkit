#!/usr/bin/env python3
"""Storage channel in ordinary UNIX modes.

The secret is not the file text. send chmods regular files that are already
in the directory — any names, any contents — and does not rewrite them.
Each file keeps one of eight modes people actually use (644, 664, 755, ...),
three bits per file. Missing carriers are added as ordinary notes, only as
many as the line needs. --key seals the line with ChaCha20-Poly1305.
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
    0o750,
    0o700,
    0o775,
)
MODE_BITS = {mode: index for index, mode in enumerate(MODES)}
COVER = (
    "status nominal. clocks agree and the notes in this folder are ordinary. "
    "nothing in the file text is the message. the next edit should look the same. "
)
PLAIN_NAMES = (
    "readme.md",
    "notes.txt",
    "draft.txt",
    "todo.txt",
    "meeting.md",
    "scratch.txt",
    "budget.csv",
    "log.txt",
)
AAD = b"chmodcc-msg"
CHMOD_GAP = 0.08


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


def cover_text(need: int) -> bytes:
    raw = bytearray()
    while len(raw) < need:
        raw.extend(COVER.encode("utf-8"))
        raw.append(0x20)
    return bytes(raw[:need])


def regular_files(path: Path) -> list[Path]:
    found: list[Path] = []
    for child in path.iterdir():
        if child.name.startswith("."):
            continue
        if child.is_symlink() or not child.is_file():
            continue
        found.append(child)
    return sorted(found, key=lambda item: item.name)


def ensure_dir(path: Path, need_write: bool) -> None:
    if not path.exists():
        die(f"директория не найдена: {path}")
    if not path.is_dir():
        die(f"это не директория: {path}")
    if need_write and not os.access(path, os.W_OK | os.X_OK):
        die(f"нет прав на запись в {path}")


def fresh_name(path: Path, used: set[str]) -> str:
    for name in PLAIN_NAMES:
        if name not in used and not (path / name).exists():
            return name
    index = 1
    while True:
        name = f"page-{index:02d}.txt"
        if name not in used and not (path / name).exists():
            return name
        index += 1


def ensure_carriers(path: Path, need: int) -> list[Path]:
    files = regular_files(path)
    used = {item.name for item in files}
    while len(files) < need:
        name = fresh_name(path, used)
        dest = path / name
        try:
            dest.write_bytes(cover_text(80 + (len(files) % 4) * 20))
            os.chmod(dest, 0o644)
        except OSError as exc:
            die(f"не удалось создать {name}: {exc}")
        used.add(name)
        files = regular_files(path)
    return files


def send(path: Path, name: str, message: str, key: bytes | None) -> int:
    text = " ".join(message.split())
    if not text:
        die("пустое сообщение")
    frame = seal_frame(name, text, key)
    raw = len(frame).to_bytes(2, "big") + frame
    if len(raw) > 4095:
        die("сообщение слишком длинное для этого lab-канала")
    modes = modes_for(to_bits(raw))
    ensure_dir(path, True)
    files = ensure_carriers(path, len(modes))
    try:
        for index, mode in enumerate(modes):
            if index:
                time.sleep(CHMOD_GAP)
            os.chmod(files[index], mode)
    except OSError as exc:
        die(f"не удалось сменить права у {files[index].name}: {exc}")
    return len(modes)


def decode(path: Path, key: bytes | None) -> tuple[str, str]:
    ensure_dir(path, False)
    files = regular_files(path)
    if not files:
        raise ValueError(f"в {path} нет обычных файлов — send ещё не запускали")
    bits: list[int] = []
    for note in files:
        mode = os.stat(note).st_mode & 0o777
        try:
            value = MODE_BITS[mode]
        except KeyError:
            break
        bits.extend(((value >> 2) & 1, (value >> 1) & 1, value & 1))
        raw = bits_to_bytes(bits)
        if len(raw) < 2:
            continue
        length = int.from_bytes(raw[:2], "big")
        if length <= 0 or length > 4095:
            break
        if len(raw) < 2 + length:
            continue
        opened = open_frame(raw[2 : 2 + length], key)
        if opened is None:
            raise ValueError("не удалось прочитать сообщение (другой --key или повреждённые права)")
        return opened
    raise ValueError("в правах файлов нет целого сообщения")


def show(who: str, text: str, color: bool) -> None:
    stamp = time.strftime("%H:%M:%S")
    print(f"{paint(stamp, '2', color)}  {paint(who, '33', color)}: {text}", flush=True)


def watch(path: Path, key: bytes | None, color: bool) -> None:
    print("жду каталог, Ctrl-C чтобы выйти", flush=True)
    previous: tuple | None = None
    shown: tuple | None = None
    while True:
        try:
            snap = tuple(
                (note.name, os.stat(note).st_mode & 0o777)
                for note in regular_files(path)
            ) if path.is_dir() else tuple()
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
        description="Hide a line in ordinary UNIX modes of files already in a directory.",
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
                ("  everyday modes, files left intact", "36"),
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
        print(paint(f"✓  {count} files\n", "32", color), end="", flush=True)

    if args.message is not None:
        once(args.message)
        return
    print("строка уходит в права уже лежащих файлов, Ctrl-D чтобы выйти", flush=True)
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
