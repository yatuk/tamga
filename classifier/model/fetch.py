"""Fetch the model the classifier image carries, at image build.

Each file of ``files.txt`` is fetched at the revision named on its line and
checked against the SHA-256 there. A file that cannot be fetched or whose
hash differs stops the build; nothing half-written is left in place.

Usage::

    python fetch.py FILES DEST [BASE_URL]

BASE_URL defaults to the model's repository; a file is fetched from
``BASE_URL/REVISION/PATH``.
"""

from __future__ import annotations

import hashlib
import os
import sys
import time
import urllib.request
from pathlib import Path

BASE_URL = "https://huggingface.co/Horizon-Labs/prompt-injection-guard-small/resolve"
ATTEMPTS = 3
CHUNK = 1 << 20


class FetchError(RuntimeError):
    """A file could not be fetched, or is not the pinned one."""


def read_files(path: Path) -> list[tuple[str, str, str]]:
    """The (path, revision, sha256) lines of a files list."""
    out = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) != 3 or len(parts[2]) != 64 or ".." in parts[0].split("/") or parts[0].startswith("/"):
            raise FetchError(f"{path}:{n}: want PATH REVISION SHA256")
        out.append((parts[0], parts[1], parts[2].lower()))
    if not out:
        raise FetchError(f"{path}: no files listed")
    return out


def fetch_one(url: str, dest: Path, sha256: str) -> None:
    """Fetch url to dest when its SHA-256 is sha256."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    part = dest.with_name(dest.name + ".part")
    last: Exception | None = None
    for attempt in range(1, ATTEMPTS + 1):
        digest = hashlib.sha256()
        try:
            with urllib.request.urlopen(url, timeout=60) as resp, part.open("wb") as out:
                while chunk := resp.read(CHUNK):
                    digest.update(chunk)
                    out.write(chunk)
        except OSError as exc:
            last = exc
            part.unlink(missing_ok=True)
            if attempt < ATTEMPTS:
                time.sleep(2 * attempt)
            continue
        got = digest.hexdigest()
        if got != sha256:
            part.unlink(missing_ok=True)
            raise FetchError(f"{url}: SHA-256 {got}, want {sha256}")
        os.replace(part, dest)
        return
    raise FetchError(f"{url}: {last}")


def fetch_all(files: Path, dest: Path, base_url: str = BASE_URL) -> list[Path]:
    written = []
    for path, revision, sha256 in read_files(files):
        target = dest / path
        fetch_one(f"{base_url.rstrip('/')}/{revision}/{path}", target, sha256)
        print(f"{path} {revision[:8]} sha256 ok", flush=True)
        written.append(target)
    return written


def main(argv: list[str]) -> int:
    if len(argv) not in (2, 3):
        print(__doc__, file=sys.stderr)
        return 2
    try:
        fetch_all(Path(argv[0]), Path(argv[1]), *argv[2:])
    except FetchError as exc:
        print(f"model fetch failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
