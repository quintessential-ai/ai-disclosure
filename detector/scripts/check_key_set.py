"""Check the published key set before it goes live.

Usage: python scripts/check_key_set.py [PATH]

PATH defaults to ``public/.well-known/ai-disclosure-jwks.json`` in this
repository. Exits 0 when the set is sound, 1 with one line per problem
otherwise. The rules are those of KEYS.md.
"""

from __future__ import annotations

import os
import stat
import sys
from collections import Counter
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from ai_disclosure_verify.jws import (
    JwksError,
    b64url_decode,
    jwk_thumbprint,
    keys_from_jwks,
    parse_json,
)
from ai_disclosure_verify.keys import MAX_JWKS_BYTES

DEFAULT_PATH = (
    Path(__file__).resolve().parents[2]
    / "public"
    / ".well-known"
    / "ai-disclosure-jwks.json"
)


def seen_twice(entries: list[object]) -> set[str]:
    """The ``kid`` values that more than one entry carries."""
    counts = Counter(
        kid
        for entry in entries
        if isinstance(entry, dict) and isinstance(kid := entry.get("kid"), str)
    )
    return {kid for kid, count in counts.items() if count > 1}


def check_key_set(document: object) -> list[str]:
    """Return one message per problem in the key set; empty when it is sound."""
    try:
        keys = keys_from_jwks(document)
    except JwksError as exc:
        return [str(exc)]
    assert isinstance(document, dict)  # keys_from_jwks accepted it

    problems: list[str] = []
    seen: set[str] = set()
    repeated = seen_twice(document["keys"])
    for index, entry in enumerate(document["keys"]):
        if not isinstance(entry, dict):
            problems.append(f"key {index}: not a JSON object")
            continue
        kid = entry.get("kid")
        name = f"key {index} (kid {kid!r})"
        if entry.get("kty") != "OKP" or entry.get("crv") != "Ed25519":
            problems.append(f"{name}: not an Ed25519 OKP key")
            continue
        if "d" in entry:
            problems.append(f"{name}: has a private 'd' member")
        if entry.get("use") != "sig":
            problems.append(f"{name}: 'use' must be 'sig', got {entry.get('use')!r}")
        if entry.get("alg") != "EdDSA":
            problems.append(f"{name}: 'alg' must be 'EdDSA', got {entry.get('alg')!r}")
        if "kid" not in entry:
            problems.append(f"{name}: missing 'kid'")
            continue
        if not isinstance(kid, str):
            problems.append(f"{name}: 'kid' is not a string")
            continue
        if not kid:
            problems.append(f"{name}: 'kid' is empty, and an empty kid names no key")
            continue
        if kid in seen:
            problems.append(f"{name}: duplicate kid")
        seen.add(kid)
        # Checkers skip an unusable entry instead of failing the set, so the
        # thumbprint comes from the entry itself, not from keys_from_jwks.
        try:
            public = Ed25519PublicKey.from_public_bytes(b64url_decode(entry["x"]))
        except (KeyError, TypeError, ValueError):
            problems.append(f"{name}: 'x' is not a canonical Ed25519 public key")
            continue
        if kid not in keys and kid not in repeated:
            key_ops = entry.get("key_ops", ["verify"])
            if not isinstance(key_ops, list) or "verify" not in key_ops:
                reason = "'key_ops' is not a list that includes 'verify'"
            else:
                reason = "see the problems above"
            problems.append(f"{name}: checkers would skip this entry: {reason}")
        expected = jwk_thumbprint(public)
        if kid != expected:
            problems.append(f"{name}: kid is not the RFC 7638 thumbprint {expected}")
    return problems


def main(argv: list[str]) -> int:
    path = Path(argv[1]) if len(argv) > 1 else DEFAULT_PATH
    # Checkers refuse a fetched set over this size, so it fails here unparsed.
    # The file is opened without blocking, so a pipe nobody writes to cannot
    # hold the check, and its descriptor must name a regular file: reading a
    # pipe or a device can wait forever whatever the byte limit. The size is
    # checked before reading, and the read stops one byte past the cap, for a
    # file whose size the system does not report.
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                print(f"{path}: not a regular file", file=sys.stderr)
                return 1
            too_large = info.st_size > MAX_JWKS_BYTES
            data = b""
            while not too_large and len(data) <= MAX_JWKS_BYTES:
                chunk = os.read(fd, MAX_JWKS_BYTES + 1 - len(data))
                if not chunk:
                    break
                data += chunk
        finally:
            os.close(fd)
    except OSError as exc:
        print(f"{path}: cannot read: {exc.strerror or exc}", file=sys.stderr)
        return 1
    if too_large or len(data) > MAX_JWKS_BYTES:
        print(f"{path}: larger than {MAX_JWKS_BYTES} bytes", file=sys.stderr)
        return 1
    try:
        # The checkers' own parser, so a set they would refuse fails here too.
        document = parse_json(data)
    except ValueError as exc:
        print(f"{path}: not valid JSON: {exc}", file=sys.stderr)
        return 1
    problems = check_key_set(document)
    for problem in problems:
        print(f"{path}: {problem}", file=sys.stderr)
    if not problems:
        assert isinstance(document, dict)  # check_key_set accepted it
        count = len(document["keys"])
        print(f"{path}: ok ({count} key{'s' if count != 1 else ''})")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
