"""Shared helpers for building PyPI wheels and npm packages from the
GoReleaser archives of one pqgate release. Standard library only."""

from __future__ import annotations

import hashlib
import pathlib
import re
import tarfile
import zipfile

# GoReleaser (os, arch) for every archive we repackage.
PLATFORMS = [
    ("linux", "amd64"),
    ("linux", "arm64"),
    ("darwin", "amd64"),
    ("darwin", "arm64"),
    ("windows", "amd64"),
    ("windows", "arm64"),
]

ARCHIVE_RE = re.compile(r"^pqgate_(?P<version>[^_]+)_(?P<os>[a-z]+)_(?P<arch>[a-z0-9]+)\.(?:tar\.gz|zip)$")


def find_archives(dist: pathlib.Path) -> tuple[str, dict[tuple[str, str], pathlib.Path]]:
    """Return the release version and the archive for every platform,
    after checking each one against checksums.txt."""
    sums: dict[str, str] = {}
    for line in (dist / "checksums.txt").read_text().splitlines():
        digest, _, name = line.strip().partition("  ")
        if name:
            sums[name] = digest

    versions = set()
    found: dict[tuple[str, str], pathlib.Path] = {}
    for path in sorted(dist.iterdir()):
        m = ARCHIVE_RE.match(path.name)
        if not m:
            continue
        key = (m["os"], m["arch"])
        if key not in PLATFORMS:
            continue
        want = sums.get(path.name)
        got = hashlib.sha256(path.read_bytes()).hexdigest()
        if want != got:
            raise SystemExit(f"{path.name}: sha256 {got} does not match checksums.txt ({want})")
        versions.add(m["version"])
        found[key] = path

    missing = [f"{o}/{a}" for o, a in PLATFORMS if (o, a) not in found]
    if missing:
        raise SystemExit(f"missing archives in {dist}: {', '.join(missing)}")
    if len(versions) != 1:
        raise SystemExit(f"expected one version in {dist}, found {sorted(versions)}")
    return versions.pop(), found


def read_binary(archive: pathlib.Path, goos: str) -> bytes:
    """Extract the pqgate executable from a release archive."""
    name = "pqgate.exe" if goos == "windows" else "pqgate"
    if archive.name.endswith(".zip"):
        with zipfile.ZipFile(archive) as zf:
            return zf.read(name)
    with tarfile.open(archive, "r:gz") as tf:
        member = tf.getmember(name)
        f = tf.extractfile(member)
        if f is None:
            raise SystemExit(f"{archive.name}: {name} is not a regular file")
        return f.read()


def repo_root() -> pathlib.Path:
    return pathlib.Path(__file__).resolve().parents[2]


def text_file(name: str) -> bytes:
    return (repo_root() / name).read_bytes()


