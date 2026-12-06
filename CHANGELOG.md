# Changelog

All notable changes are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- One-command installs: Homebrew (`brew install skayyyone/tap/pqgate`), Scoop, PyPI
  (`pipx install pqgate`) and npm (`npx pqgate`), all repackaging the same signed release binaries.
  Release automation also prepares the winget manifest.

## [0.1.0] - 2026-12-06

### Added

- First release candidate (v0.1.0).
- Source scanning for Python, JavaScript/TypeScript and C# with 104 detection rules, using real syntax
  trees with import, alias and constant resolution.
- Dependency inventory from npm, PyPI and NuGet lockfiles and project files.
- Certificates, keys (including ML-DSA/ML-KEM by OID), JWKS and SSH keys; nginx, Apache, OpenSSL and
  sshd configuration.
- Live TLS probe (negotiated and accepted groups including X25519MLKEM768 and SecP384r1MLKEM1024, versions,
  TLS 1.2 suites, certificate chain) and SSH KEXINIT probe.
- NIST IR 8547 and CNSA 2.0 policy packs with citations and migration fixes per language.
- CycloneDX 1.6 and 1.7 CBOM, SARIF 2.1.0, JSON, Markdown and terminal output.
- Diff gating (`--diff-base`), baselines, inline suppressions with mandatory reasons, readiness score.
- GitHub Action with SARIF upload, a single updated PR comment and checksum plus provenance verification.
