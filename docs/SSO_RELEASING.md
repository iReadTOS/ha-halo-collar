# SSO fork — release procedure

This is an additional maintainer procedure for the experimental SSO fork. Also read
[upstream's releasing checklist](RELEASING.md) and [the SSO limitations](../README_SSO_IMPORT.md).

The fork's **`main`** mirrors upstream. **`sso/develop`** contains our experimental SSO
implementation and is the default branch. Never put fork-specific release version
bumps on `main`, and do not rewrite the existing `v0.8.1b1` tag.

**No script in this guide publishes, tags, or deploys automatically.** The release
preparation helper edits the local checkout only. Only create an actual GitHub release
after reviewing every test and the changes to the source archive.

## A. Prepare an isolated release branch

The version `0.8.1b2` is an *example* of the next prerelease. Pick a fresh version
for the release being prepared; never reuse a version already published.

```bash
cd ~/ha-halo-collar/ha-halo-collar-sso-upstream
git status --short
git switch sso/develop
git pull --ff-only origin sso/develop
git fetch --tags origin
# Check the candidate tag does not already exist on the remote:
git ls-remote --tags origin refs/tags/v0.8.1b2
# If the command lists a tag, STOP and choose an unused version.
git switch -c release/sso-v0.8.1b2
python scripts/sso_release.py prepare 0.8.1b2
```

Preparation performs the following on the **release branch only**:

- Updates both `pyproject.toml` and `custom_components/halo_collar/manifest.json`.
- Changes the release manifest's codeowner, documentation, and issue link to the fork.
- Runs `uv lock` to synchronize `uv.lock` with the new project version.
- Checks that source and lockfile versions match the release branch name.

Review the resulting changes. In particular, check that `uv lock` did not introduce
unrelated dependency updates, review fork links and any README/support references,
and keep the original MIT license. If the lockfile update is broader than expected,
investigate before committing. `sso/develop` intentionally keeps the upstream
`0.8.0` metadata until a release is prepared.

```bash
git diff --stat
git diff -- pyproject.toml custom_components/halo_collar/manifest.json uv.lock
python scripts/sso_release.py check
uv lock --check
```

## B. Verify before publishing

Run the existing suites **and** the isolated synthetic research suite:

```bash
uv run --locked --extra dev pytest -q
uv run --locked --extra dev ruff check .
uv run --locked --extra dev ruff format --check .
uv run --no-project --python 3.14.2 \
  --with 'PyJWT[crypto]>=2.10,<3' --with 'aiohttp>=3.9,<4' \
  python -m unittest discover -s research -p 'test_*.py' -q
uv run --isolated --python 3.14.2 \
  --with-requirements requirements_test_ha_stable.txt pytest -q
uv run --isolated --python 3.12.7 \
  --with homeassistant==2024.12.0 --with josepy==1.14.0 \
  --with pytest==8.3.3 --with pytest-asyncio==0.24.0 \
  pytest -q tests/test_tracker_compat.py tests/test_api_transport.py \
    tests/test_status_compat.py tests/test_telemetry_compat.py
uv build --out-dir dist/sso-v0.8.1b2
python scripts/verify_release_artifacts.py dist/sso-v0.8.1b2
```

Also review security/privacy-sensitive changes and the current physical-control
safety tests. In particular, do **not** test live fence-disable, Find or Recall
commands merely to validate a release. Read-only telemetry and the official Halo
app are safer smoke-test signals. SSO relies on an unofficial mobile OAuth client;
release testing does not establish vendor authorization or future compatibility.

Commit the release preparation and push its dedicated branch:

```bash
git add pyproject.toml custom_components/halo_collar/manifest.json uv.lock
# If other reviewed documentation edits are needed, stage them separately.
git diff --cached --check
git commit -m 'chore(release): prepare SSO v0.8.1b2'
git push -u origin release/sso-v0.8.1b2
```

Review **all** of these GitHub Actions on the release commit: `Lint`, `Validate`,
`SSO offline research tests`, and `SSO release checks`. Confirm the release
artifact-integrity job is green and compare the exact commit SHA before tagging.
The release checks also run automatically when a `v*` tag is pushed.

## C. Tag and publish only after checks pass

Use the tested release branch and exact commit. Avoid moving an existing tag.
This command creates an **annotated** tag but does not publish it yet:

```bash
git switch release/sso-v0.8.1b2
git status --short
python scripts/sso_release.py check
git tag -a v0.8.1b2 -m 'Experimental Halo Collar SSO v0.8.1b2'
git push origin v0.8.1b2
```

Then open [the fork's Releases page](https://github.com/iReadTOS/ha-halo-collar/releases)
and create a release **from that existing tag**, marking it as a **prerelease**.
Describe features, fixes, compatibility, migration steps, open SSO limitations,
and the rollback path. Verify tag-triggered CI passed as well.

Do not push a different commit under a published tag, change the tag to make CI
green, or overwrite an earlier prerelease.

## D. Deployment, rollback, and branch hygiene

1. Preserve the current working `v0.8.1b1` in Home Assistant until the new release
   has passed its tests. Back up Home Assistant before upgrading.
2. Install the newly published prerelease through Marketplace when you choose.
3. Restart Home Assistant and verify both collars, recent telemetry, account
   identity, and the absence of credential/refresh errors over normal operation.
4. Confirm all physical-control options are still disabled unless explicitly
   configured for a reviewed, safe purpose. Do not use them to test connectivity.
5. If a release fails, inspect logs after redacting them and revert to the prior
   known-working version using the prior tag and your backup as needed.
6. **Do not merge the version bump back into `sso/develop`.** Keep development
   on the feature branch; take future release branches from the latest tested
   SSO development commit. Keep `main` synchronized with upstream separately.

Never include vaults, callback URLs, tokens, secrets, device IDs, pet names,
coordinates, or raw diagnostics in commits, releases, build artifacts, or issues.
