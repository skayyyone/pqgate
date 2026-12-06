# Package managers (maintainer notes)

Every tag `vX.Y.Z` runs `.github/workflows/release.yml`:

1. GoReleaser builds, signs and uploads the release archives, then publishes:
   - the Homebrew cask to [skayyyone/homebrew-tap](https://github.com/skayyyone/homebrew-tap) (`Casks/pqgate.rb`),
   - the Scoop manifest to [skayyyone/scoop-bucket](https://github.com/skayyyone/scoop-bucket) (`pqgate.json`),
   - the winget manifests to a branch `pqgate-X.Y.Z` in the fork
     [skayyyone/winget-pkgs](https://github.com/skayyyone/winget-pkgs).
   These need the `PACKAGES_GITHUB_TOKEN` secret and are skipped without it. Prereleases are skipped.
2. `scripts/packaging/build_wheels.py` and `build_npm.py` repackage the same archives (checked against
   `checksums.txt`) into six PyPI wheels and seven npm packages (`pqgate` plus `pqgate-<os>-<cpu>`).
3. The wheels go to PyPI by trusted publishing (no token) and the npm packages go to npm with
   `NPM_TOKEN` and provenance. Versions already published are skipped.

If PyPI or npm fails (for example an expired token), fix it, then go to **Actions → Release → Run
workflow**, enter the tag (for example `v0.1.1`) and run it. That re-runs only the PyPI and npm part.

CI (`packaging` job) builds a snapshot of all of this on every pull request and installs the wheel and
the npm package.

## One-time setup

### Homebrew tap and Scoop bucket

1. Open <https://github.com/new>. Owner `skayyyone`, Repository name `homebrew-tap`, **Public**, tick
   **Add a README file**, then **Create repository**.
2. Repeat with the name `scoop-bucket`.

### winget fork

1. Open <https://github.com/microsoft/winget-pkgs/fork>. Keep the name `winget-pkgs` and **Copy the
   master branch only** ticked, then **Create fork**.
2. Before each release, open <https://github.com/skayyyone/winget-pkgs> and click **Sync fork → Update
   branch** so the new branch starts from current upstream.

### PACKAGES_GITHUB_TOKEN

1. Open <https://github.com/settings/personal-access-tokens/new> (fine-grained token).
2. Token name `pqgate packages`, Expiration **366 days** (or custom), Resource owner `skayyyone`.
3. Repository access: **Only select repositories**, pick `homebrew-tap`, `scoop-bucket` and
   `winget-pkgs`.
4. Permissions: **Repository permissions → Contents → Read and write** (Metadata read-only is added
   automatically). Nothing else.
5. **Generate token** and copy it (it is shown once).
6. Open <https://github.com/skayyyone/pqgate/settings/secrets/actions/new>. Name
   `PACKAGES_GITHUB_TOKEN`, paste the token as the Secret, **Add secret**.

### PyPI (trusted publishing, no token)

1. Create an account at <https://pypi.org/account/register/>, verify the email and turn on two-factor
   authentication (PyPI requires it to publish).
2. Open <https://pypi.org/manage/account/publishing/>, choose the **GitHub** tab under **Add a new
   pending publisher** and enter:
   - PyPI Project Name: `pqgate`
   - Owner: `skayyyone`
   - Repository name: `pqgate`
   - Workflow name: `release.yml`
   - Environment name: `pypi`
3. **Add**. The project `pqgate` is created on the first successful publish.

### npm

1. Create an account at <https://www.npmjs.com/signup> and turn on two-factor authentication.
2. Avatar → **Access Tokens** → **Generate New Token** → **Granular Access Token**.
3. Name `pqgate release`, Expiration the longest offered (90 days), **Packages and scopes → Permissions: Read
   and write**, **All packages** (the packages do not exist yet), and tick **Bypass two-factor
   authentication** so CI can publish. **Generate token** and copy it.
4. Open <https://github.com/skayyyone/pqgate/settings/secrets/actions/new>. Name `NPM_TOKEN`, paste,
   **Add secret**.
5. Write tokens expire. After the first release you can switch each of the seven packages to npm
   trusted publishing (package **Settings → Trusted publishing → GitHub Actions**, workflow
   `release.yml`) and delete the token; the workflow already has `id-token: write`.

## After each release

- **winget**: open <https://github.com/skayyyone/winget-pkgs>, click **Compare & pull request** on the
  `pqgate-X.Y.Z` banner (base repository `microsoft/winget-pkgs`, base `master`), tick the checklist in
  the template and **Create pull request**. The first time, reply to the CLA bot with
  `@microsoft-github-policy-service agree`. Validation runs automatically; a moderator merges it,
  usually within a few days. After the first version is merged, `winget install skayyyone.pqgate`
  works and can go into the README.
- Check the installs:

  ```sh
  brew install skayyyone/tap/pqgate && pqgate version
  pipx install pqgate && pqgate version
  npx pqgate@latest version
  ```

  ```powershell
  scoop bucket add skayyyone https://github.com/skayyyone/scoop-bucket
  scoop install pqgate; pqgate version
  ```
