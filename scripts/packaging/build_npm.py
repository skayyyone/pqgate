#!/usr/bin/env python3
"""Build the npm packages for one pqgate release from the GoReleaser archives.

Layout (the esbuild/biome pattern):
  pqgate                 launcher; lists every platform package as an
                         optionalDependency, npm installs only the one whose
                         os/cpu match
  pqgate-<os>-<cpu>      the native binary for one platform

Usage: build_npm.py --dist dist --out npm
Publish every pqgate-* platform directory before the pqgate directory.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import shutil
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import find_archives, read_binary, text_file  # noqa: E402

NODE_OS = {"linux": "linux", "darwin": "darwin", "windows": "win32"}
NODE_CPU = {"amd64": "x64", "arm64": "arm64"}

COMMON = {
    "license": "Apache-2.0",
    "author": "The pqgate Authors",
    "homepage": "https://github.com/skayyyone/pqgate#readme",
    "bugs": {"url": "https://github.com/skayyyone/pqgate/issues"},
    # npm provenance checks that this matches the repository that built it.
    "repository": {"type": "git", "url": "git+https://github.com/skayyyone/pqgate.git"},
}

README = """# pqgate

Post-quantum crypto inventory and CI gate. pqgate finds quantum-vulnerable
cryptography (RSA, ECDSA, ECDH, DH and more) in source code, dependencies,
config and live TLS/SSH endpoints, writes a CycloneDX 1.6 CBOM, and fails
CI only on new findings, with deadlines mapped to CNSA 2.0 and NIST IR 8547.

```sh
npx pqgate scan .
# or
npm install -g pqgate
```

This package runs the same signed, single-file Go binary that is published
on [GitHub Releases](https://github.com/skayyyone/pqgate/releases).
Documentation, the GitHub Action and other install methods:
https://github.com/skayyyone/pqgate
"""


def write_json(path: pathlib.Path, data: dict) -> None:
    path.write_text(json.dumps(data, indent=2) + "\n")


def common_files(pkg_dir: pathlib.Path, readme: str) -> None:
    (pkg_dir / "README.md").write_text(readme)
    (pkg_dir / "LICENSE").write_bytes(text_file("LICENSE"))
    (pkg_dir / "NOTICE").write_bytes(text_file("NOTICE"))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dist", type=pathlib.Path, required=True, help="directory with the release archives and checksums.txt")
    ap.add_argument("--out", type=pathlib.Path, required=True, help="directory to write package directories to")
    args = ap.parse_args()

    version, archives = find_archives(args.dist)
    if args.out.exists():
        shutil.rmtree(args.out)
    args.out.mkdir(parents=True)

    optional = {}
    for (goos, goarch), archive in sorted(archives.items()):
        node_os, cpu = NODE_OS[goos], NODE_CPU[goarch]
        name = f"pqgate-{node_os}-{cpu}"
        exe = "pqgate.exe" if goos == "windows" else "pqgate"
        pkg_dir = args.out / name
        (pkg_dir / "bin").mkdir(parents=True)
        binary = pkg_dir / "bin" / exe
        binary.write_bytes(read_binary(archive, goos))
        binary.chmod(0o755)
        common_files(pkg_dir, f"# {name}\n\nThe {node_os}-{cpu} binary for [pqgate](https://www.npmjs.com/package/pqgate). Install `pqgate` instead of this package.\n")
        write_json(
            pkg_dir / "package.json",
            {
                "name": name,
                "version": version,
                "description": f"The {node_os}-{cpu} binary for pqgate",
                **COMMON,
                "os": [node_os],
                "cpu": [cpu],
                "files": ["bin", "NOTICE"],
                "preferUnplugged": True,
            },
        )
        optional[name] = version
        print(pkg_dir)

    main_dir = args.out / "pqgate"
    (main_dir / "bin").mkdir(parents=True)
    launcher = main_dir / "bin" / "pqgate.js"
    shutil.copyfile(pathlib.Path(__file__).resolve().parent / "npm" / "pqgate.js", launcher)
    launcher.chmod(0o755)
    common_files(main_dir, README)
    write_json(
        main_dir / "package.json",
        {
            "name": "pqgate",
            "version": version,
            "description": "Post-quantum crypto inventory and CI gate with CycloneDX 1.6 CBOM output",
            "keywords": ["post-quantum", "pqc", "cbom", "cyclonedx", "cryptography", "security", "cnsa", "sbom"],
            **COMMON,
            "bin": {"pqgate": "bin/pqgate.js"},
            "files": ["bin", "NOTICE"],
            "engines": {"node": ">=18"},
            "optionalDependencies": optional,
        },
    )
    print(main_dir)


if __name__ == "__main__":
    main()
