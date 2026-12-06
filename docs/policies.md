# Policy packs

A policy pack turns an inventory into verdicts. pqgate ships two packs:

- `nist-ir-8547` (default): NIST IR 8547's transition schedule. Quantum-vulnerable public-key algorithms are
  deprecated after 2030 and disallowed after 2035; algorithms broken today are flagged as disallowed now.
- `cnsa-2.0`: NSA CNSA 2.0 parameter sets (ML-KEM-1024, ML-DSA-87, LMS/XMSS, AES-256, SHA-384/512).

Use several with `--policy nist-ir-8547,cnsa-2.0`; a finding's severity is the highest of its verdicts.
Results are readiness evidence, not a compliance certification.

## Format

```yaml
id: my-org
name: My organisation's crypto policy
citation: { title: "Internal crypto standard v3", url: https://example.com/crypto-standard }
rules:                       # evaluated in order; the first match wins
  - id: myorg.no-rsa-encryption
    title: RSA encryption is not allowed
    when: { family: [RSA], primitive: [pke] }
    status: disallowed       # free text shown in reports and the CBOM
    severity: high           # critical, high, medium, low, info, none
    deadline: "2027-06-30"   # optional
    message: "{{.Name}} must be replaced by ML-KEM."
    fix: migrate-kem         # optional: a built-in fix id
    citation: { title: "...", url: https://... }   # optional, overrides the pack citation
```

`when` conditions (all given conditions must hold):

| Key | Matches |
| --- | --- |
| `kind` | `algorithm`, `certificate`, `related-crypto-material`, `protocol`, `library` |
| `family` / `not_family` | Algorithm family, such as `RSA`, `ECDH`, `ML-KEM`, `AES`, `SHA-1`, `TLS-Legacy` |
| `quantum` | `vulnerable`, `safe`, `classically-broken`, `unknown` |
| `primitive` | CycloneDX primitive: `signature`, `pke`, `kem`, `key-agree`, `hash`, `block-cipher`, `ae`, `mac`, `kdf`, ... |
| `param_set_not` | Parameter set is not one of these (`["1024"]` for ML-KEM) |
| `key_size_below` | Known key size below this many bits |
| `mode` | Cipher mode, such as `ECB` |
| `hybrid` | `true` for PQ/classical hybrids such as X25519MLKEM768 |
| `source` | Evidence source: `source`, `dependency`, `certificate`, `key`, `config`, `network` |

The message is a Go template with `.Name`, `.Family`, `.KeySize`, `.Primitive` and `.Bits`
(classical security bits).

Built-in fix ids: `migrate-kem`, `migrate-signature`, `migrate-public-key`, `replace-broken-hash`,
`replace-broken-crypto`, `aes-256`, `sha-384`, `disable-legacy-tls`.
