#!/usr/bin/env python3
"""Build one PyPI wheel per platform from the GoReleaser archives.

Each wheel installs the native pqgate binary straight onto PATH (through
the wheel's .data/scripts directory), so `pipx install pqgate` and
`pip install pqgate` give the same binary as the GitHub release. The small
`pqgate` Python package only adds `python -m pqgate`.

Usage: build_wheels.py --dist dist --out wheels
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import pathlib
import re
import sys
import zipfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import find_archives, read_binary, text_file  # noqa: E402

# Go static binaries (CGO_ENABLED=0) run on any glibc or musl Linux. Go
# 1.26 needs macOS 12 or later.
WHEEL_TAGS = {
    ("linux", "amd64"): "manylinux_2_17_x86_64.manylinux2014_x86_64.musllinux_1_1_x86_64",
    ("linux", "arm64"): "manylinux_2_17_aarch64.manylinux2014_aarch64.musllinux_1_1_aarch64",
    ("darwin", "amd64"): "macosx_12_0_x86_64",
    ("darwin", "arm64"): "macosx_12_0_arm64",
    ("windows", "amd64"): "win_amd64",
    ("windows", "arm64"): "win_arm64",
}

# Fixed timestamp so the same archives always give byte-identical wheels.
EPOCH = (1980, 1, 1, 0, 0, 0)

INIT_PY = '''"""pqgate: post-quantum crypto inventory and CI gate.

This package ships the native pqgate binary. Run `pqgate` or
`python -m pqgate`.
"""

__version__ = "{version}"
'''

MAIN_PY = '''import os
import shutil
import subprocess
import sys
import sysconfig


def find_pqgate() -> str:
    exe = "pqgate" + (sysconfig.get_config_var("EXE") or "")
    candidates = [os.path.join(sysconfig.get_path("scripts"), exe)]
    user_scheme = sysconfig.get_preferred_scheme("user")
    candidates.append(os.path.join(sysconfig.get_path("scripts", scheme=user_scheme), exe))
    for path in candidates:
        if os.path.isfile(path):
            return path
    found = shutil.which(exe)
    if found:
        return found
    raise SystemExit("pqgate: binary not found; reinstall with `pipx install pqgate`")


def main() -> None:
    binary = find_pqgate()
    args = [binary, *sys.argv[1:]]
    if sys.platform == "win32":
        sys.exit(subprocess.call(args))
    os.execv(binary, args)


if __name__ == "__main__":
    main()
'''

DESCRIPTION = """# pqgate

Post-quantum crypto inventory and CI gate. pqgate finds quantum-vulnerable
cryptography (RSA, ECDSA, ECDH, DH and more) in source code, dependencies,
config and live TLS/SSH endpoints, writes a CycloneDX 1.6 CBOM, and fails
CI only on new findings, with deadlines mapped to CNSA 2.0 and NIST IR 8547.

```sh
pipx install pqgate
pqgate scan .
```

This package installs the same signed, single-file Go binary that is
published on [GitHub Releases](https://github.com/skayyyone/pqgate/releases).
Documentation, the GitHub Action and other install methods:
https://github.com/skayyyone/pqgate
"""


def pep440(version: str) -> str:
    """Map a SemVer tag version (0.2.0-rc.1) to PEP 440 (0.2.0rc1)."""
    m = re.fullmatch(r"(\d+\.\d+\.\d+)(?:-(alpha|beta|rc|dev)\.?(\d+))?", version)
    if not m:
        raise SystemExit(f"cannot map version {version!r} to PEP 440")
    base, pre, num = m.groups()
    if not pre:
        return base
    return base + {"alpha": "a", "beta": "b", "rc": "rc", "dev": ".dev"}[pre] + num


def record_line(name: str, data: bytes) -> str:
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
    return f"{name},sha256={digest},{len(data)}"


def build_wheel(out: pathlib.Path, version: str, tag: str, goos: str, binary: bytes) -> pathlib.Path:
    dist_info = f"pqgate-{version}.dist-info"
    data_dir = f"pqgate-{version}.data"
    exe = "pqgate.exe" if goos == "windows" else "pqgate"

    metadata = "\n".join(
        [
            "Metadata-Version: 2.4",
            "Name: pqgate",
            f"Version: {version}",
            "Summary: Post-quantum crypto inventory and CI gate with CycloneDX 1.6 CBOM output",
            "Author: The pqgate Authors",
            "License-Expression: Apache-2.0",
            "License-File: LICENSE",
            "License-File: NOTICE",
            "Project-URL: Homepage, https://github.com/skayyyone/pqgate",
            "Project-URL: Source, https://github.com/skayyyone/pqgate",
            "Project-URL: Issues, https://github.com/skayyyone/pqgate/issues",
            "Project-URL: Changelog, https://github.com/skayyyone/pqgate/blob/main/CHANGELOG.md",
            "Keywords: post-quantum,pqc,cbom,cyclonedx,cryptography,security,cnsa",
            "Classifier: Development Status :: 4 - Beta",
            "Classifier: Environment :: Console",
            "Classifier: Intended Audience :: Developers",
            "Classifier: Topic :: Security :: Cryptography",
            "Classifier: Programming Language :: Go",
            "Requires-Python: >=3.9",
            "Description-Content-Type: text/markdown",
            "",
            DESCRIPTION,
        ]
    )
    wheel_meta = "\n".join(
        [
            "Wheel-Version: 1.0",
            "Generator: pqgate build_wheels.py",
            "Root-Is-Purelib: false",
            *[f"Tag: py3-none-{t}" for t in tag.split(".")],
            "",
        ]
    )

    files: list[tuple[str, bytes, int]] = [
        ("pqgate/__init__.py", INIT_PY.format(version=version).encode(), 0o644),
        ("pqgate/__main__.py", MAIN_PY.encode(), 0o644),
        (f"{data_dir}/scripts/{exe}", binary, 0o755),
        (f"{dist_info}/licenses/LICENSE", text_file("LICENSE"), 0o644),
        (f"{dist_info}/licenses/NOTICE", text_file("NOTICE"), 0o644),
        (f"{dist_info}/METADATA", metadata.encode(), 0o644),
        (f"{dist_info}/WHEEL", wheel_meta.encode(), 0o644),
    ]
    record = [record_line(n, d) for n, d, _ in files] + [f"{dist_info}/RECORD,,"]
    files.append((f"{dist_info}/RECORD", ("\n".join(record) + "\n").encode(), 0o644))

    path = out / f"pqgate-{version}-py3-none-{tag}.whl"
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data, mode in files:
            info = zipfile.ZipInfo(name, date_time=EPOCH)
            info.external_attr = (0o100000 | mode) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, data)
    return path


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dist", type=pathlib.Path, required=True, help="directory with the release archives and checksums.txt")
    ap.add_argument("--out", type=pathlib.Path, required=True, help="directory to write wheels to")
    args = ap.parse_args()

    version, archives = find_archives(args.dist)
    py_version = pep440(version)
    args.out.mkdir(parents=True, exist_ok=True)
    for (goos, goarch), archive in sorted(archives.items()):
        wheel = build_wheel(args.out, py_version, WHEEL_TAGS[(goos, goarch)], goos, read_binary(archive, goos))
        print(wheel)


if __name__ == "__main__":
    main()
