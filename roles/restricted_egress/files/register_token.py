#!/usr/bin/env python3
"""Register or revoke a short-lived per-attempt proxy token (M2).

The adapter calls this once per `restricted_egress` attempt, before the
container starts, and revokes it when the attempt ends. Present it to the proxy
as Basic userinfo/`Proxy-Authorization` `<attempt-id>:<token>`; the proxy
requires that username to equal the registered attempt id (M2). Only a SHA-256
digest and the expiry are stored; the opaque token is printed once on stdout and
is never written to the repository, the issue, or a log.

Token file format (root-owned, root:paperclip-egress 0640):

  {"version": 1, "tokens": {"<attempt-id>": {"sha256": "<64 hex>",
                                             "expires_at": <unix epoch>}}}

Usage:
  register_token.py --attempt-id ID [--ttl 900] [--file PATH]
  register_token.py --attempt-id ID --revoke [--file PATH]

Exit codes: 0 ok, 2 usage/config error, 78 storage error.
"""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import hashlib
import json
import os
import re
import secrets
import sys
import time
from pathlib import Path

DEFAULT_FILE = "/etc/paperclip-egress/proxy-tokens.json"
ATTEMPT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
HEX_RE = re.compile(r"^[0-9a-f]{64}$")
MIN_TTL = 30
MAX_TTL = 24 * 60 * 60


class TokenError(RuntimeError):
    pass


def _load(path: Path) -> dict:
    if not path.exists():
        return {"version": 1, "tokens": {}}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise TokenError(f"cannot read token file: {exc.__class__.__name__}") from exc
    if raw == {}:
        # The egress role seeds a fresh empty store as {} (copy force:false, so
        # it never overwrites real tokens). Treat that as the canonical empty
        # document so a freshly provisioned host is registrable; a non-empty
        # object with the wrong shape is still refused below.
        return {"version": 1, "tokens": {}}
    if not isinstance(raw, dict) or raw.get("version") != 1 or not isinstance(raw.get("tokens"), dict):
        raise TokenError("token file has an unexpected shape")
    for attempt, entry in raw["tokens"].items():
        if not ATTEMPT_RE.fullmatch(str(attempt)) or not isinstance(entry, dict):
            raise TokenError("token file has an invalid attempt entry")
        if not HEX_RE.fullmatch(str(entry.get("sha256", ""))) or not isinstance(entry.get("expires_at"), int):
            raise TokenError("token file has an invalid digest or expiry")
    return raw


def _store(path: Path, document: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(document, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(tmp, 0o640)
    try:
        import grp

        gid = grp.getgrnam("paperclip-egress").gr_gid
        os.chown(tmp, 0, gid)
    except (ImportError, KeyError):
        pass
    os.replace(tmp, path)


@contextlib.contextmanager
def _lock(path: Path):
    lock_path = path.with_name(path.name + ".lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    handle = open(lock_path, "w", encoding="utf-8")
    try:
        fcntl.flock(handle, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(handle, fcntl.LOCK_UN)
        handle.close()


def register(path: Path, attempt_id: str, ttl: int, now: int | None = None) -> str:
    if not ATTEMPT_RE.fullmatch(attempt_id):
        raise TokenError("invalid attempt id")
    if not MIN_TTL <= ttl <= MAX_TTL:
        raise TokenError(f"ttl must be {MIN_TTL}..{MAX_TTL} seconds")
    now = int(time.time()) if now is None else now
    token = secrets.token_urlsafe(32)
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with _lock(path):
        document = _load(path)
        tokens = {
            key: value
            for key, value in document["tokens"].items()
            if value.get("expires_at", 0) > now
        }
        tokens[attempt_id] = {"sha256": digest, "expires_at": now + ttl}
        _store(path, {"version": 1, "tokens": tokens})
    return token


def revoke(path: Path, attempt_id: str) -> bool:
    if not ATTEMPT_RE.fullmatch(attempt_id):
        raise TokenError("invalid attempt id")
    with _lock(path):
        document = _load(path)
        removed = document["tokens"].pop(attempt_id, None) is not None
        _store(path, document)
    return removed


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--attempt-id", required=True)
    parser.add_argument("--ttl", type=int, default=900)
    parser.add_argument("--file", type=Path, default=Path(DEFAULT_FILE))
    parser.add_argument("--revoke", action="store_true")
    args = parser.parse_args(argv)

    try:
        if args.revoke:
            removed = revoke(args.file, args.attempt_id)
            print(f"proxy_token_revoked={'yes' if removed else 'no'}")
            return 0
        token = register(args.file, args.attempt_id, args.ttl)
    except TokenError as exc:
        print(f"proxy_token=failed reason={exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"proxy_token=failed reason={exc.__class__.__name__}", file=sys.stderr)
        return 78

    print(f"proxy_attempt={args.attempt_id}")
    print(f"proxy_token={token}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
