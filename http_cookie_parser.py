"""Parse individual Set-Cookie header values without HTTP access."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

_COOKIE_NAME = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
_COOKIE_OCTETS = r"\x21\x23-\x2B\x2D-\x3A\x3C-\x5B\x5D-\x7E"
_COOKIE_VALUE = re.compile(rf"^(?:[{_COOKIE_OCTETS}]*|\"[{_COOKIE_OCTETS}]*\")$")


def parse_set_cookie(line: str) -> dict[str, object]:
    parts = line.strip(" \t").split(";")
    if not parts or "=" not in parts[0]:
        raise ValueError("cookie pair must contain name=value")
    name, value = parts[0].split("=", 1)
    name = name.strip(" \t")
    value = value.strip(" \t")
    if not _COOKIE_NAME.fullmatch(name):
        raise ValueError(f"invalid cookie name {name!r}")
    if not _COOKIE_VALUE.fullmatch(value):
        raise ValueError("invalid cookie value")
    attributes: list[dict[str, object]] = []
    for part in parts[1:]:
        part = part.strip(" \t")
        if not part:
            continue
        attribute_name, separator, attribute_value = part.partition("=")
        attribute_name = attribute_name.strip(" \t")
        if not _COOKIE_NAME.fullmatch(attribute_name):
            raise ValueError(f"invalid cookie attribute name {attribute_name!r}")
        attributes.append({
            "name": attribute_name,
            "lowerName": attribute_name.lower(),
            "value": attribute_value.strip(" \t") if separator else None,
            "flag": not bool(separator),
        })
    return {"name": name, "value": value, "attributes": attributes}


def parse_lines(text: str) -> list[dict[str, object]]:
    results = []
    # HTTP field lines end at CRLF (or a single CR/LF in captured text files).
    # str.splitlines() also treats Unicode separators such as U+2028 as boundaries,
    # which can turn one malformed field value into multiple apparently valid cookies.
    for number, line in enumerate(re.split(r"\r\n|\r|\n", text), start=1):
        if not line.strip(" \t"):
            continue
        try:
            results.append(parse_set_cookie(line))
        except ValueError as exc:
            raise ValueError(f"line {number}: {exc}") from exc
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Parse saved Set-Cookie values; no network requests are made.")
    parser.add_argument("source", help="UTF-8 file with one Set-Cookie value per line, or - for stdin")
    args = parser.parse_args(argv)
    try:
        if args.source == "-":
            text = sys.stdin.read().removeprefix("\ufeff")
        else:
            text = Path(args.source).read_text(encoding="utf-8-sig")
        result = parse_lines(text)
    except (OSError, UnicodeError, ValueError) as exc:
        print(f"http-cookie-parser: {exc}", file=sys.stderr)
        return 2
    json.dump(result, sys.stdout, ensure_ascii=True, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
