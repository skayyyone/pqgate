# Contributing to pqgate

Thanks for helping. pqgate's value is accuracy, so every change that affects what is reported comes with a
test that proves it.

## Development

You need Go (the version in `go.mod` or newer) and git.

```sh
go build ./...
go test -race ./...
golangci-lint run          # v2; config in .golangci.yml
go generate ./...          # regenerates the CycloneDX registry tables
```

CI runs the same commands on Linux, macOS and Windows, plus short fuzzing runs and a self-scan.

## Adding or changing a detection rule

Rules live in `rules/<language>/*.yaml`; see [docs/rules.md](docs/rules.md) for the format.

1. Add the rule.
2. Add a line that exercises it to a fixture in `testdata/rules/<language>/`, with an `expect:` comment
   naming exactly what must be reported on that line:

   ```python
   k = rsa.generate_private_key(public_exponent=65537, key_size=2048)  # expect: RSA-2048
   ```

3. Add a look-alike that must **not** be reported (a user method with the same name, a string, a shadowed
   import) without an `expect:` comment.
4. `go test ./internal/scan -run TestRuleFixtures`. The test fails on any missing finding, any extra finding,
   and any rule without a fixture.

## Changing a policy pack

Policy packs live in `policies/`. Each rule must cite its source. Add a case to
`internal/policy/policy_test.go` for any changed verdict, and never describe results as "compliant":
pqgate produces readiness evidence.

## Pull requests

- Keep each PR to one change and explain why it is needed.
- Use [Conventional Commits](https://www.conventionalcommits.org/) prefixes (`feat:`, `fix:`, `docs:`,
  `test:`, `chore:`); the release notes are generated from them.
- Update `CHANGELOG.md` under "Unreleased" for user-visible changes.
- By contributing you agree that your contribution is licensed under the Apache License 2.0.

## Releasing (maintainers)

1. Move the "Unreleased" changelog entries under the new version.
2. Tag `vX.Y.Z` on `main` and push the tag. The release workflow builds with GoReleaser, signs
   `checksums.txt` with Sigstore, attaches SBOMs and publishes build provenance.
3. Update the version in the README's Action example. (A moving `v0` major tag can be added later so users can follow `@v0`.)

Please follow the [Code of Conduct](CODE_OF_CONDUCT.md).
