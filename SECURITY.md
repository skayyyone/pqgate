# Security policy

## Supported versions

Only the latest release receives security fixes while pqgate is below 1.0.

## Reporting a vulnerability

Please do not open a public issue. Use GitHub's private vulnerability reporting:
**Security → Report a vulnerability** on this repository. You should get a reply within 5 working days.
Please include the version, a description and, if you can, a minimal reproduction.

We will confirm the issue, prepare a fix and a release, and credit you in the advisory unless you ask us
not to.

## Scope

In scope: the pqgate binary, the GitHub Action, and release artifacts. Examples: a crafted repository or
endpoint that makes pqgate execute code, read files outside the scanned path, write outside the requested
output files, or leak key material into reports; a way to make the gate pass while hiding findings.

A missing detection or a false positive is a bug, not a vulnerability: please open an issue.

## Verifying releases

Every release publishes `checksums.txt`, a Sigstore bundle for it, CycloneDX SBOMs and GitHub build
provenance:

```sh
sha256sum --check --ignore-missing checksums.txt
gh attestation verify pqgate_<version>_<os>_<arch>.tar.gz --repo skayyyone/pqgate
cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github.com/skayyyone/pqgate/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Network probing

`pqgate probe` and `--tls`/`--ssh` only perform handshakes and never send application data. Only probe
systems you are authorized to test.
