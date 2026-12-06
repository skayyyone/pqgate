# Writing detection rules

Rules are YAML files in `rules/<language>/`. They are embedded in the binary at build time.

```yaml
rules:
  - id: py.cryptography.rsa.generate          # <lang prefix>.<library>.<what>
    language: python                          # python, javascript (also TS/TSX) or csharp
    library: pyca/cryptography
    message: RSA key pair generation
    calls:                                    # fully qualified names after import resolution
      - cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key
    params:
      bits: { pos: 1, kw: key_size }          # positional index and/or keyword name
    emit: { algorithm: RSA, key_size: $bits, function: keygen }
    confidence: 0.95
```

## Matching

- `calls` match call sites (including `new`), `refs` match attribute or member references such as
  `padding.PKCS1v15` or `SecurityAlgorithms.RsaSha256`. Names are resolved through imports, aliases,
  `using` directives (including global usings) and simple assignments.
- In JavaScript, `crypto.subtle` and `window.crypto.subtle` resolve to `webcrypto.subtle.*`.

## Parameters

| Key | Meaning |
| --- | --- |
| `pos` | Positional argument index (0-based). |
| `kw` | Keyword or named argument. |
| `path` | Dot path into an object literal argument, `a|b` for alternatives (`modulusLength`, `name`). |
| `map` | Lower-cased value to replacement; `~` means "not statically knowable". |
| `default` | Value when the argument is absent or `None`/`null` (the map applies). |
| `callee` | Take the value from the callee name: `1` is the last segment, `2` the one before. |
| `split` | Keep the part before this separator. |

`emit` fields (`algorithm`, `primitive`, `key_size`, `curve`, `param_set`, `mode`, `padding`, `function`) can
reference parameters as `$name`, or `$a|$b` for the first that is set. A `$ref` rule emits the referenced
name itself. Other keys:

- `require: [param]`: only report when the parameter is present.
- `skip_if: {param: [values]}`: do not report for these values.
- `non_security_if: {param: value}`: mark as non-security (severity capped at info).
- `confidence`: (0, 1]. Values that cannot be resolved statically lower it and report the algorithm as
  `unresolved`.

Algorithm names are normalised by `internal/algo`; `go test ./internal/engine` fails if a rule names an
algorithm or curve that pqgate does not know.

Every rule needs a fixture line; see [CONTRIBUTING.md](../CONTRIBUTING.md).
