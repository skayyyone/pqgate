# Recommended repository settings

These are settings for the `skayyyone/pqgate` repository (and a good default for projects adopting the
pqgate Action).

## Branch protection for `main` (Settings → Rules → Rulesets)

- Require a pull request before merging, with 1 approval and dismissal of stale approvals.
- Require status checks to pass: `lint`, `test (ubuntu-latest)`, `test (macos-latest)`,
  `test (windows-latest)`, `fuzz`, `self-scan`.
- Require branches to be up to date before merging.
- Require linear history; block force pushes and deletions.
- Require signed commits (optional but recommended).

## Tags

Add a tag ruleset for `v*` that only maintainers can create, and block deletion and updates of
`v*.*.*` tags. Moving the major tag (`v0`) is the only allowed update.

## Security (Settings → Code security)

- Enable private vulnerability reporting (SECURITY.md points to it).
- Enable Dependabot alerts and security updates; `.github/dependabot.yml` keeps Go modules and Actions
  current.
- Enable secret scanning and push protection.

## Actions (Settings → Actions → General)

- Workflow permissions: read repository contents by default; workflows request more per job.
- Require approval for workflows from first-time contributors' forks.
- Actions are pinned to full commit SHAs; Dependabot updates the pins.
