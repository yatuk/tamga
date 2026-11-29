"""Air-gap archive layout. Python standard library only.

The shell scripts call this. It copies files, writes manifest.json, seals a
.tar.gz with SHA256SUMS, and checks an archive before anything is written
to the install directory.

SHA256SUMS is GNU text mode: 64 hex digits, two spaces, a relative path,
one file per line, LF endings. The file does not list itself.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import sys
import tarfile
from pathlib import Path


def _die(message: str) -> None:
    print(f"airgap: {message}", file=sys.stderr)
    raise SystemExit(1)


def _is_env_name(name: str) -> bool:
    """Secret env files stay out. The example template is not one of them."""
    if name == ".env.example":
        return False
    return name == ".env" or name.startswith(".env.")


def _parts(name: str) -> list[str] | None:
    """Archive-relative parts, or None when the name is not safe to extract."""
    if name == "" or "\x00" in name or "\n" in name or "\r" in name:
        return None
    text = name.replace("\\", "/")
    if text.startswith("/"):
        return None
    if len(text) >= 2 and text[1] == ":":
        return None
    if text.startswith("./"):
        text = text[2:]
    parts = []
    for part in text.split("/"):
        if part == "" or part == ".":
            continue
        if part == "..":
            return None
        parts.append(part)
    if not parts:
        return None
    return parts


def _link_stays(member_name: str, target: str) -> bool:
    """True when a link target resolves inside the archive root."""
    if target == "" or "\x00" in target:
        return False
    target = target.replace("\\", "/")
    if target.startswith("/") or (len(target) >= 2 and target[1] == ":"):
        return False
    base = _parts(member_name)
    if base is None:
        return False
    parts = base[:-1]
    for part in target.split("/"):
        if part == "" or part == ".":
            continue
        if part == "..":
            if not parts:
                return False
            parts.pop()
            continue
        parts.append(part)
    return True


def _under(root: Path, relative: str) -> Path:
    parts = _parts(relative)
    if parts is None:
        _die(f"refusing path traversal: {relative}")
    dest = root.joinpath(*parts)
    root_resolved = root.resolve()
    dest_resolved = dest.resolve() if dest.exists() else Path(os.path.abspath(dest))
    if dest_resolved != root_resolved and root_resolved not in dest_resolved.parents:
        _die(f"refusing path traversal: {relative}")
    return dest


def copy_tree(src: str, dst: str) -> None:
    source = Path(src)
    if not source.is_dir():
        _die(f"not a directory: {src}")
    target = Path(dst)
    target.mkdir(parents=True, exist_ok=True)
    for dirpath, dirnames, filenames in os.walk(source, followlinks=False):
        current = Path(dirpath)
        # Do not descend into a linked directory.
        dirnames[:] = [d for d in dirnames if not (current / d).is_symlink()]
        relative = current.relative_to(source)
        out_dir = target if str(relative) == "." else target / relative
        out_dir.mkdir(parents=True, exist_ok=True)
        for name in filenames:
            if _is_env_name(name):
                print(f"airgap: skipping {current / name}", file=sys.stderr)
                continue
            path = current / name
            if path.is_symlink():
                print(f"airgap: skipping symlink {path}", file=sys.stderr)
                continue
            if not path.is_file():
                continue
            shutil.copy2(path, out_dir / name)


def copy_file(src: str, dst: str) -> None:
    source = Path(src)
    if not source.is_file() or source.is_symlink():
        _die(f"not a regular file: {src}")
    if _is_env_name(source.name) or _is_env_name(Path(dst).name):
        _die(f"refusing to pack an env file: {dst}")
    dest = Path(dst)
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, dest)


def _image_ids(inspected: str, archive: Path) -> list[str]:
    """The ids the saved image can have after `docker load`.

    The containerd image store names an image by the digest of its index, the
    older store by the digest of its config, and the two machines need not use
    the same one. Both digests are in the `docker save` file.
    """
    ids = [inspected]
    try:
        with tarfile.open(archive, "r:") as tf:
            def read(name: str):
                member = tf.extractfile(name)
                return json.load(member) if member else []

            for entry in read("manifest.json"):
                config = str(entry.get("Config", ""))
                digest = config.rsplit("/", 1)[-1].removesuffix(".json")
                ids.append(f"sha256:{digest}")
            try:
                for entry in read("index.json").get("manifests", []):
                    ids.append(str(entry.get("digest", "")))
            except KeyError:
                pass
    except (tarfile.TarError, KeyError, ValueError, AttributeError):
        pass
    out: list[str] = []
    for value in ids:
        hexpart = value.removeprefix("sha256:")
        good = value.startswith("sha256:") and len(hexpart) == 64 and all(c in "0123456789abcdef" for c in hexpart)
        if (good or value == inspected) and value not in out:
            out.append(value)
    return out


def write_manifest(tsv_path: str, dest_path: str, version: str) -> None:
    images = []
    raw = Path(tsv_path).read_text(encoding="utf-8").replace("\r\n", "\n").replace("\r", "\n")
    for line in raw.split("\n"):
        if line == "":
            continue
        parts = line.split("\t")
        if len(parts) != 5:
            _die(f"bad image record: {line!r}")
        image, tag, image_id, size, archive = parts
        if _parts(archive) is None:
            _die(f"refusing path traversal: {archive}")
        try:
            size_int = int(size)
        except ValueError:
            _die(f"bad image size for {image}: {size}")
        if image == "" or image_id == "" or tag == "":
            _die(f"incomplete image record: {line!r}")
        images.append({
            "image": image,
            "tag": tag,
            "id": image_id,
            "ids": _image_ids(image_id, Path(tsv_path).parent / archive),
            "size": size_int,
            "archive": archive,
        })
    if not images:
        _die("image list is empty")
    payload = {"version": version, "images": images}
    text = json.dumps(payload, indent=2) + "\n"
    Path(dest_path).write_bytes(text.encode("utf-8"))


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _rel(stage: Path, path: Path) -> str:
    return path.relative_to(stage).as_posix()


def seal(stage: str, archive: str) -> None:
    root = Path(stage)
    if not root.is_dir():
        _die(f"not a directory: {stage}")
    sums_path = root / "SHA256SUMS"
    if sums_path.exists():
        sums_path.unlink()
    files: list[tuple[str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        current = Path(dirpath)
        dirnames[:] = sorted(d for d in dirnames if not (current / d).is_symlink())
        for name in dirnames:
            rel = _rel(root, current / name)
            if _parts(rel) is None:
                _die(f"refusing path traversal: {rel}")
        for name in sorted(filenames):
            path = current / name
            rel = _rel(root, path)
            if path.is_symlink():
                _die(f"refusing to pack a symlink: {rel}")
            if _is_env_name(name):
                _die(f"refusing to pack an env file: {rel}")
            if _parts(rel) is None:
                _die(f"refusing path traversal: {rel}")
            if not path.is_file():
                continue
            files.append((rel, path))
    lines = [f"{_sha256(path)}  {rel}\n" for rel, path in files]
    sums_path.write_bytes("".join(lines).encode("utf-8"))
    dest = Path(archive)
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(dest, "w:gz", format=tarfile.PAX_FORMAT) as bundle:
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            current = Path(dirpath)
            if current != root:
                info = tarfile.TarInfo(name=_rel(root, current))
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                bundle.addfile(info)
            for name in sorted(filenames):
                path = current / name
                rel = _rel(root, path)
                info = bundle.gettarinfo(str(path), arcname=rel)
                info.uid = 0
                info.gid = 0
                info.uname = ""
                info.gname = ""
                if not info.isreg():
                    _die(f"refusing to pack a non-regular file: {rel}")
                with path.open("rb") as handle:
                    bundle.addfile(info, handle)


def _open(archive: str) -> tarfile.TarFile:
    path = Path(archive)
    if not path.is_file():
        _die(f"archive not found: {archive}")
    try:
        return tarfile.open(path, "r:gz")
    except tarfile.TarError as exc:
        _die(f"not a gzip tar archive: {exc}")


def _member_map(tf: tarfile.TarFile) -> dict[str, tarfile.TarInfo]:
    found: dict[str, tarfile.TarInfo] = {}
    for member in tf.getmembers():
        name = member.name.replace("\\", "/")
        if name.startswith("./"):
            name = name[2:]
        if name in found:
            _die(f"duplicate archive member: {name}")
        found[name] = member
    return found


def _parse_sums(payload: bytes) -> list[tuple[str, str]]:
    try:
        text = payload.decode("utf-8")
    except UnicodeError:
        _die("SHA256SUMS is not utf-8")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    rows: list[tuple[str, str]] = []
    for line_no, line in enumerate(text.split("\n"), start=1):
        if line == "":
            continue
        if line.startswith("\\"):
            _die(f"SHA256SUMS line {line_no} uses an escaped name")
        sep = "  " if "  " in line else (" *" if " *" in line else "")
        if sep == "":
            _die(f"SHA256SUMS line {line_no} is not 'hash  name'")
        digest, name = line.split(sep, 1)
        if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            _die(f"SHA256SUMS line {line_no} has a bad hash")
        if name == "" or name.startswith(" "):
            _die(f"SHA256SUMS line {line_no} has an empty name")
        rows.append((digest, name))
    if not rows:
        _die("SHA256SUMS lists no files")
    return rows


def _hash_member(tf: tarfile.TarFile, member: tarfile.TarInfo) -> str:
    handle = tf.extractfile(member)
    if handle is None:
        _die(f"cannot read archive member: {member.name}")
    digest = hashlib.sha256()
    while True:
        chunk = handle.read(1 << 20)
        if not chunk:
            break
        digest.update(chunk)
    return digest.hexdigest()


def check(archive: str) -> list[str]:
    """Return every problem. An empty list means the archive may be unpacked.

    Checksums of regular files are compared before this returns. Nothing is
    written. Link targets are not opened.
    """
    errors: list[str] = []
    with _open(archive) as tf:
        members = _member_map(tf)
        sums_member = members.get("SHA256SUMS")
        if sums_member is None or not sums_member.isreg():
            return ["SHA256SUMS is missing from the archive"]
        handle = tf.extractfile(sums_member)
        if handle is None:
            return ["SHA256SUMS is missing from the archive"]
        rows = _parse_sums(handle.read())
        listed: dict[str, str] = {}
        for digest, name in rows:
            if name in listed:
                errors.append(f"SHA256SUMS lists {name} more than once")
                continue
            listed[name] = digest
            parts = _parts(name)
            if parts is None or name.replace("\\", "/").rstrip("/") != "/".join(parts):
                errors.append(f"refusing path traversal: {name}")
                continue
            member = members.get(name)
            if member is None:
                errors.append(f"SHA256SUMS mismatch: {name} is not in the archive")
                continue
            if not member.isreg():
                errors.append(f"SHA256SUMS lists {name}, which is not a regular file")
                continue
            got = _hash_member(tf, member)
            if got != digest:
                errors.append(f"SHA256SUMS mismatch: {name}")
        for name, member in members.items():
            parts = _parts(name)
            if parts is None or name.replace("\\", "/").rstrip("/") != "/".join(parts):
                errors.append(f"refusing path traversal: {name}")
                continue
            if member.issym() or member.islnk():
                target = member.linkname or ""
                if not _link_stays(name, target):
                    errors.append(f"refusing link that leaves the archive: {name} -> {target}")
                continue
            if member.isdir():
                continue
            if not member.isreg():
                errors.append(f"refusing special archive member: {name}")
                continue
            if name != "SHA256SUMS" and name not in listed:
                errors.append(f"SHA256SUMS mismatch: {name} is not listed")
    return errors


def verify(archive: str) -> None:
    print("checking SHA256SUMS", file=sys.stderr)
    errors = check(archive)
    if errors:
        for error in errors:
            print(f"airgap: {error}", file=sys.stderr)
        raise SystemExit(1)
    print("SHA256SUMS match")


def materialize(archive: str, dest: str) -> None:
    errors = check(archive)
    if errors:
        for error in errors:
            print(f"airgap: {error}", file=sys.stderr)
        raise SystemExit(1)
    root = Path(dest)
    root.mkdir(parents=True, exist_ok=True)
    with _open(archive) as tf:
        for member in tf.getmembers():
            name = member.name.replace("\\", "/")
            if name.startswith("./"):
                name = name[2:]
            if member.isdir():
                _under(root, name).mkdir(parents=True, exist_ok=True)
                continue
            base = name.rsplit("/", 1)[-1]
            if _is_env_name(base):
                print(f"airgap: not writing {name}", file=sys.stderr)
                continue
            target = _under(root, name)
            if member.isreg():
                target.parent.mkdir(parents=True, exist_ok=True)
                handle = tf.extractfile(member)
                if handle is None:
                    _die(f"cannot read archive member: {name}")
                with target.open("wb") as out:
                    shutil.copyfileobj(handle, out)
                continue
            if member.issym() or member.islnk():
                # Verified to stay inside the archive. Recreate it only when
                # the platform allows; the bundles these scripts write have none.
                _die(f"archive contains a link ({name}); unpack that member by hand after review")
            _die(f"refusing special archive member: {name}")


def install_tree(src: str, dest: str) -> None:
    source = Path(src)
    target = Path(dest)
    if not source.is_dir():
        _die(f"not a directory: {src}")
    target.mkdir(parents=True, exist_ok=True)
    for dirpath, dirnames, filenames in os.walk(source, followlinks=False):
        current = Path(dirpath)
        dirnames[:] = sorted(d for d in dirnames if not (current / d).is_symlink())
        relative = current.relative_to(source)
        out_dir = target if str(relative) == "." else _under(target, relative.as_posix())
        out_dir.mkdir(parents=True, exist_ok=True)
        for name in sorted(filenames):
            path = current / name
            rel = path.relative_to(source).as_posix()
            if path.is_symlink():
                _die(f"refusing to install a symlink: {rel}")
            if _is_env_name(name):
                print(f"airgap: not writing {rel}", file=sys.stderr)
                continue
            out = _under(target, rel)
            out.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, out)


def list_images(manifest_path: str) -> None:
    data = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    images = data.get("images")
    if not isinstance(images, list) or not images:
        _die("manifest.json has no images")
    out = io.BytesIO()
    for item in images:
        try:
            row = "\t".join([
                item["image"],
                item["tag"],
                " ".join(item.get("ids") or [item["id"]]),
                str(int(item["size"])),
                item["archive"],
            ])
        except (KeyError, TypeError, ValueError):
            _die("manifest.json image record is missing image, tag, id, size, or archive")
        if _parts(item["archive"]) is None:
            _die(f"refusing path traversal: {item['archive']}")
        out.write(row.encode("utf-8") + b"\n")
    sys.stdout.buffer.write(out.getvalue())


def main(argv: list[str]) -> None:
    if len(argv) < 2:
        _die("tarlib command missing")
    command = argv[1]
    if command == "copy-tree" and len(argv) == 4:
        copy_tree(argv[2], argv[3])
    elif command == "copy-file" and len(argv) == 4:
        copy_file(argv[2], argv[3])
    elif command == "manifest" and len(argv) == 5:
        write_manifest(argv[2], argv[3], argv[4])
    elif command == "seal" and len(argv) == 4:
        seal(argv[2], argv[3])
    elif command == "verify" and len(argv) == 3:
        verify(argv[2])
    elif command == "materialize" and len(argv) == 4:
        materialize(argv[2], argv[3])
    elif command == "install-tree" and len(argv) == 4:
        install_tree(argv[2], argv[3])
    elif command == "list-images" and len(argv) == 3:
        list_images(argv[2])
    else:
        _die(f"unknown tarlib command: {' '.join(argv[1:])}")


if __name__ == "__main__":
    main(sys.argv)
