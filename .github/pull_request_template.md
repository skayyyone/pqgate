## What and why

<!-- What does this change and why is it needed? Link the issue if there is one. -->

## How it was tested

<!-- Fixtures added (testdata/rules), tests run, real repositories scanned. -->

## Checklist

- [ ] New or changed detection rules have `expect:` fixture lines, including a look-alike that must not match
- [ ] Changed verdicts have a case in `internal/policy/policy_test.go`
- [ ] `go test ./...` and `golangci-lint run` pass
- [ ] `CHANGELOG.md` updated for user-visible changes
