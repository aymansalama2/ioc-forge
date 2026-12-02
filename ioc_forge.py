"""Normalize common indicators of compromise without network access."""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def refang(value: str) -> str:
    result = value.strip()
    result = re.sub(r"^hxxps://", "https://", result, flags=re.IGNORECASE)
    result = re.sub(r"^hxxp://", "http://", result, flags=re.IGNORECASE)
    return result.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")


def defang(value: str) -> str:
    result = re.sub(r"^https://", "hxxps://", value, flags=re.IGNORECASE)
    result = re.sub(r"^http://", "hxxp://", result, flags=re.IGNORECASE)
    return result.replace(".", "[.]").replace("@", "[@]")


def classify(value: str) -> str:
    candidate = refang(value)
    if SHA256_RE.fullmatch(candidate):
        return "sha256"
    if EMAIL_RE.fullmatch(candidate):
        return "email"
    try:
        ipaddress.ip_address(candidate)
        return "ipv4" if "." in candidate else "ipv6"
    except ValueError:
        pass
    parsed = urlsplit(candidate)
    if parsed.scheme in {"http", "https"} and parsed.netloc:
        return "url"
    if re.fullmatch(r"(?=.{1,253}$)([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,63}", candidate):
        return "domain"
    return "unknown"


def normalize(value: str) -> dict[str, str]:
    raw = value.strip()
    canonical = refang(raw)
    kind = classify(canonical)
    if kind == "url":
        parsed = urlsplit(canonical)
        canonical = urlunsplit((parsed.scheme.lower(), parsed.netloc.lower(), parsed.path, parsed.query, ""))
    elif kind in {"domain", "email"}:
        canonical = canonical.lower()
    return {"value": raw, "type": kind, "canonical": canonical, "defanged": defang(canonical)}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path)
    parser.add_argument("--format", choices=("json", "jsonl"), default="json")
    args = parser.parse_args()
    results = [normalize(line) for line in args.path.read_text(encoding="utf-8").splitlines() if line.strip()]
    if args.format == "jsonl":
        print("\n".join(json.dumps(item) for item in results))
    else:
        print(json.dumps(results, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
