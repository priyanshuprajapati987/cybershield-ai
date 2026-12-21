---
name: github-release
description: Cut and publish a GitHub release with the gh CLI — semver version bump, changelog update, tagging, generated release notes, artifact upload, and post-release verification. Use when the user says "cut a release", "publish version X", "tag this version", "ship a new version", "make a GitHub release", or asks to get the current work out to users.
---

# Cut a Release

A release is a promise: the tag must build, test, and describe itself.

## 1. Decide the version (semver)

- **major** — breaking API/CLI changes (renamed commands, changed output shapes)
- **minor** — new features, backwards-compatible (new commands, new flags)
- **patch** — fixes only

Look at history for the convention: `git tag --sort=-v:refname | head`, `gh release list`.

## 2. Pre-flight (never tag a red tree)

```sh
git status --porcelain            # clean tree
git pull --ff-only                # up to date
gh run list --limit 5             # latest CI on main is green
```

Run the real test suite locally (repo's own command, e.g.
`python -m unittest discover -s tests`). **If tests fail → stop, fix first.**

## 3. Bump + changelog

1. Version source — find where the project keeps it (search first):
   `grep -rn "__version__\|version" --include="*.py" --include="*.toml" | head`
2. Bump it in every place it lives (single source of truth if the repo has one).
3. Update `CHANGELOG.md` (create if absent) — keep a changelog format:

```markdown
## [1.4.0] - 2026-12-21
### Added
- …
### Fixed
- …
### Security
- …
```

4. Commit: `chore(release): v1.4.0` (match repo convention).

## 4. Tag + publish

```sh
# preferred: let GitHub generate notes from PRs since last tag
gh release create v1.4.0 --title "v1.4.0" --generate-notes

# or with a curated notes file
gh release create v1.4.0 --title "v1.4.0" --notes-file RELEASE_NOTES.md

# attach built artifacts (binaries, wheels, zip)
gh release upload v1.4.0 dist/* --clobber
```

- Tag format must match existing tags (`v1.4.0` vs `1.4.0` — copy the repo).
- Mark pre-releases: `--prerelease`. Draft for review: `--draft`.

## 5. Verify

```sh
gh release view v1.4.0          # notes + assets render
gh release list                 # ordering sane?
git push origin main --follow-tags   # if tag made locally, not via gh
```

## 6. After

- Close milestone / issues: comment `Shipped in v1.4.0` on the relevant issues.
- If the repo has a `latest` channel or docs with install instructions, check them.
- Announce only if the user asks.

## Gotchas

- Never move/delete a published tag silently — if the release is bad, delete the
  release *and* ask the user before deleting the tag (`gh release delete` + `git push --delete`).
- `--generate-notes` only covers PRs since the previous tag — hand-written notes
  for security fixes, migrations, and breaking changes.
- Windows: tag objects are fine, but test the packaged artifact (path separators,
  `.exe` names) before uploading.
