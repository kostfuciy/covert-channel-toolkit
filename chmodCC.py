#!/usr/bin/env python3
"""Storage channel in UNIX permission bits.

The bytes of the message are the file modes in one shared directory.
File contents are only a placeholder, so a reader that looks at the text
and skips metadata does not see the message.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path

LEN_NAME = "cc-len"
SLOT_PREFIX = "cc-"


def die(message: str) -> None:
    raise SystemExit(message)


def banner(rows: list[str]) -> None:
    width = max(46, *(len(row) for row in rows))
    rule = "═" * width
    print(f"\033[36m╔{rule}╗\033[0m")
    for row in rows:
        print(f"\033[36m║\033[0m{row.ljust(width)}\033[36m║\033[0m")
    print(f"\033[36m╚{rule}╝\033[0m")


def ensure_dir(path: Path, need_write: bool) -> None:
    if not path.exists():
        die(f"директория не найдена: {path}")
    if not path.is_dir():
        die(f"это не директория: {path}")
    if need_write and not os.access(path, os.W_OK | os.X_OK):
        die(f"нет прав на запись в {path}")


def slot_name(index: int) -> str:
    return f"{SLOT_PREFIX}{index:04d}"


def is_ours(name: str) -> bool:
    if name == LEN_NAME:
        return True
    if not name.startswith(SLOT_PREFIX):
        return False
    tail = name[len(SLOT_PREFIX) :]
    return tail.isdigit() and len(tail) == 4


def clear_ours(path: Path) -> None:
    for child in path.iterdir():
        if child.is_file() and is_ours(child.name):
            try:
                child.unlink()
            except OSError as exc:
                die(f"не удалось удалить {child.name}: {exc}")


def send(path: Path, message: str) -> None:
    data = message.encode("utf-8")
    if not data:
        die("пустое сообщение")
    if len(data) > 511:
        die("сообщение длиннее 511 байт — для lab этого модуля хватает более короткой строки")
    ensure_dir(path, True)
    clear_ours(path)
    length_file = path / LEN_NAME
    try:
        length_file.write_bytes(b"len\n")
        os.chmod(length_file, len(data))
        for index, byte in enumerate(data):
            slot = path / slot_name(index)
            slot.write_bytes(b".\n")
            os.chmod(slot, byte)
    except OSError as exc:
        die(f"не удалось записать файлы: {exc}")
    print(f"записано {len(data)} байт в {path}")
    print("текст файлов служебный; байты сообщения лежат в правах (mode & 0o377)")


def recv(path: Path) -> None:
    ensure_dir(path, False)
    length_file = path / LEN_NAME
    if not length_file.is_file():
        die(f"в {path} нет {LEN_NAME}: директория пустая или send ещё не запускали")
    try:
        count = os.stat(length_file).st_mode & 0o777
    except OSError as exc:
        die(f"не удалось прочитать {LEN_NAME}: {exc}")
    if count == 0:
        die("длина сообщения равна 0")
    raw = bytearray()
    for index in range(count):
        slot = path / slot_name(index)
        if not slot.is_file():
            die(f"нет файла {slot.name} — передача оборвана")
        try:
            raw.append(os.stat(slot).st_mode & 0o377)
        except OSError as exc:
            die(f"не удалось прочитать права {slot.name}: {exc}")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        die("байты в правах не складываются в UTF-8")
    print(text)


def main() -> None:
    parser = argparse.ArgumentParser(description="chmod storage channel")
    sub = parser.add_subparsers(dest="cmd", required=True)

    send_p = sub.add_parser("send", help="записать сообщение в права файлов")
    send_p.add_argument("--dir", required=True, help="общая директория")
    send_p.add_argument("--message", required=True, help="скрываемая строка")

    recv_p = sub.add_parser("recv", help="прочитать сообщение из прав файлов")
    recv_p.add_argument("--dir", required=True, help="та же директория, что у send")

    args = parser.parse_args()
    path = Path(args.dir)
    if args.cmd == "send":
        banner(
            [
                "  chmodCC send",
                "  message stored in file modes",
                f"  dir {path}",
            ]
        )
        send(path, args.message)
        return
    banner(
        [
            "  chmodCC recv",
            "  reading file modes",
            f"  dir {path}",
        ]
    )
    recv(path)


if __name__ == "__main__":
    main()
