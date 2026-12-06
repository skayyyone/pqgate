# pqgate

[![CI](https://github.com/skayyyone/pqgate/actions/workflows/ci.yml/badge.svg)](https://github.com/skayyyone/pqgate/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/skayyyone/pqgate)](https://github.com/skayyyone/pqgate/releases/latest)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Go Reference](https://pkg.go.dev/badge/github.com/skayyyone/pqgate.svg)](https://pkg.go.dev/github.com/skayyyone/pqgate)

**Find quantum-vulnerable cryptography in your code, and stop new uses from landing in CI.**

![pqgate scanning a repo, then failing a branch that adds ECDH key exchange](docs/demo.gif)

pqgate is a single binary that inventories the cryptography in a repository and on live endpoints, writes a
[CycloneDX](https://cyclonedx.org/capabilities/cbom/) cryptographic bill of materials (CBOM) and SARIF, judges every finding against
[NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) or [CNSA 2.0](https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF), and fails a pull request only
when it *adds* something new. It is built to be quiet: findings in tests, cache keys and ETags, and
classical algorithms that sit next to a post-quantum one in a hybrid don't block anyone.

```text
$ pqgate scan .
✗ HIGH     ECDH-P-256  src/Crypto.cs:18
             ECDH key creation
             ECDH-P-256 key establishment is quantum-vulnerable (harvest-now-decrypt-later risk):
             deprecated after 2030 and disallowed after 2035. Migrate to ML-KEM (FIPS 203),
             ideally as a hybrid such as X25519MLKEM768.
             PQG-4A608046 · nist8547.qv-key-establishment · cs.dotnet.ecdh.create
  MEDIUM   RSA-3072  app/sign.py:8
  ...
PQC readiness score: 72/100 (C)
Gate: FAIL - 1 new finding(s) at or above high
```

> pqgate reports **readiness evidence**. It does not certify compliance with any standard.

## What it scans

| Source | Coverage |
| --- | --- |
| Python | `cryptography` (incl. ML-KEM/ML-DSA), PyCryptodome, `hashlib`/`hmac`, PyJWT, python-jose, `rsa`, `ecdsa`, paramiko, PyNaCl, liboqs-python, pqcrypto |
| JavaScript / TypeScript | `node:crypto`, WebCrypto, jsonwebtoken, jose, node-forge, node-rsa, elliptic, @noble/curves, @noble/post-quantum, tweetnacl, crypto-js |
| C# | `System.Security.Cryptography` (incl. .NET 10 `MLKem`/`MLDsa`/`SlhDsa`), Microsoft.IdentityModel, BouncyCastle |
| Dependencies | package-lock, yarn (v1 and berry), pnpm, requirements*.txt, Pipfile.lock, poetry.lock, uv.lock, packages.lock.json, *.csproj, Directory.Packages.props, packages.config |
| Keys and certificates | PEM/DER certificates, CSRs, public/private keys (PKCS#1, SEC1, PKCS#8, OpenSSH), JWKS, `authorized_keys`, including ML-DSA/ML-KEM keys by OID. Key bytes never appear in output. |
| Server configs | nginx, Apache, OpenSSL, sshd/ssh: key-exchange groups, host-key algorithms, legacy TLS versions |
| Live endpoints | TLS: negotiated group, accepted groups (including X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024), versions, TLS 1.2 suites, certificate chain. SSH: banner and KEXINIT (mlkem768x25519, sntrup761x25519 and more). |

Source code is parsed into real syntax trees (pure-Go tree-sitter), so pqgate follows imports, aliases,
constants and keyword arguments: `rsa.generate_private_key(65537, KEY_BITS)` is reported as RSA-3072 when
`KEY_BITS = 3072`, and a method you wrote called `generate_private_key` is not reported at all.

## Install

pqgate is a single binary with no runtime dependencies. Pick whichever you already use:

```sh
brew install skayyyone/tap/pqgate          # macOS and Linux (Homebrew)
pipx install pqgate                        # any OS with Python (or: uv tool install pqgate)
npx pqgate scan .                          # any OS with Node.js, no install (or: npm install -g pqgate)
```

On Windows with [Scoop](https://scoop.sh):

```powershell
scoop bucket add skayyyone https://github.com/skayyyone/scoop-bucket
scoop install pqgate
```

Every channel ships the same binaries as [Releases](https://github.com/skayyyone/pqgate/releases), where you
can also download an archive directly and verify it:

```sh
sha256sum --check --ignore-missing checksums.txt
gh attestation verify pqgate_*_linux_amd64.tar.gz --repo skayyyone/pqgate
```

Or build from source (Go 1.26+):

```sh
go install github.com/skayyyone/pqgate/cmd/pqgate@latest
```

## Use it in GitHub Actions

```yaml
name: pqgate
on: [pull_request, push]
permissions:
  contents: read
  security-events: write   # upload SARIF to code scanning
  pull-requests: write     # one summary comment per PR
jobs:
  pqgate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: skayyyone/pqgate@v0.1.0
        with:
          policy: nist-ir-8547     # or cnsa-2.0, or both: nist-ir-8547,cnsa-2.0
          fail-on: high
```

Pin a release tag (`@v0.1.0`) or a commit SHA; Dependabot keeps it up to date. On pull requests the action scans the base commit too and fails only on findings that are new. It uploads
SARIF to code scanning, keeps a single PR comment up to date, and writes `pqgate-cbom.json`. All inputs are
in [action.yml](action.yml).

## Command line

```sh
pqgate scan [path]                       # terminal report; exit 1 if new findings >= --fail-on
pqgate scan . --sarif out.sarif --cbom cbom.json --markdown comment.md
pqgate scan . --policy cnsa-2.0 --fail-on medium
pqgate scan . --diff-base origin/main    # only findings not present on main can fail
pqgate scan . --tls api.example.com:443  # add a live endpoint to the same report
pqgate probe api.example.com:443 ssh://git.example.com:22
pqgate baseline create                   # accept today's findings; commit .pqgate-baseline.json
pqgate rules                             # list detection rules and policy packs
```

Exit codes: `0` clean, `1` new findings at or above `--fail-on` (default `high`), `2` error.

| Severity (NIST IR 8547 pack) | Examples | Fails by default |
| --- | --- | --- |
| high | Quantum-vulnerable key establishment (RSA encryption, ECDH, DH, X25519), broken algorithms (DES, RC4, ECB mode, RSA-1024), legacy TLS | yes |
| medium | Quantum-vulnerable signatures (RSA, ECDSA, EdDSA), MD5/SHA-1 | no |
| info | Algorithms chosen at runtime, crypto dependencies, anything in non-security use | no |

Findings in tests and examples are reported but never fail the gate unless you pass `--gate-tests`.

### Configuration

Flags override `PQGATE_*` environment variables (`PQGATE_POLICY`, `PQGATE_FAIL_ON`, `PQGATE_BASELINE`,
`PQGATE_TLS_TARGETS`, `PQGATE_SSH_TARGETS`), which override `.pqgate.yaml` in the scanned directory:

```yaml
policies: [nist-ir-8547, cnsa-2.0]
fail_on: high
exclude: ["legacy/", "*.generated.ts"]
gate_tests: false
cbom_version: "1.6"   # or "1.7"
```

Paths in `.gitignore` and `.pqgateignore` are skipped, as are `node_modules`, vendored code, build output and
minified files.

### Suppressing a finding

A suppression needs a reason, or it is ignored and reported:

```python
digest = hashlib.md5(body).hexdigest()  # pqgate:ignore py.hashlib.named -- cache key, not a security use
```

The comment can sit on the line or the line above, and can name detection rules, policy rules, `prefix.*`
or `*`.

### Custom policies

A policy pack is a YAML file; pass its path to `--policy`. See [policies/](policies/) for the built-in packs and
[docs/policies.md](docs/policies.md) for the format.

## Output formats

- **CycloneDX 1.6 CBOM** (`--cbom`, `--cbom-version 1.7` for 1.7): algorithms, certificates, keys, protocols and
  crypto libraries as `cryptographic-asset` components with `pqgate:quantumStatus`, `pqgate:verdict` and
  `pqgate:severity` properties. Validated against the official schemas in CI.
- **SARIF 2.1.0** (`--sarif`): for GitHub code scanning, with stable `partialFingerprints`, `security-severity`
  and policy citations in rule help.
- **JSON** (`--json`), **Markdown** PR comment (`--markdown`), and the terminal report.

## How accurate is it?

Every detection rule has fixtures under [testdata/rules](testdata/rules) that state exactly what must be
reported on each line, and what must not; the test suite fails on any missing or extra finding. A public
precision/recall benchmark against other scanners is planned for v0.2.

Known limits in v0.1: no data-flow across functions or files; algorithms chosen at runtime are reported as
`unresolved` (info); Go and Java source are not scanned yet; the TLS probe cannot detect RSA key exchange or
3DES suites because Go's TLS stack no longer implements them.

## Roadmap

- **v0.2 (January 2027):** SSH probe improvements, dependency reachability (is the vulnerable crypto in a
  dependency actually called?), a public accuracy benchmark.
- Later: Go and Java source, more policy packs.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE).
