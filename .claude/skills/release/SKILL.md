---
name: release
description: Prepare a django-scoped-rbac release — choose the version bump, update CHANGELOG.rst, and understand how GitLab CI publishes to PyPI. Use when asked to release, bump the version, or publish.
---

# Releasing

Publishing is done by GitLab CI, not locally. Never run `uv publish` yourself.

## What CI does

The version is set in the merge request; merging publishes it. Nothing bumps
automatically.

- `version-check` (merge requests): if the MR changes `src/scoped_rbac/` or the
  published parts of `pyproject.toml`, its version must be higher than the target
  branch's and than every release on PyPI (`scripts/release.py check-bump`).
- `publish` (default branch, one at a time via `resource_group`): skips unless the
  commit is the tip of the default branch; `scripts/release.py needs-release`
  exits 10 when the version is already on PyPI (nothing to do); otherwise
  `create-release` tags `vX.Y.Z` and creates the GitLab release, then `uv build`
  and `uv publish` upload it. The tag comes before the upload, so a failed upload
  can be retried; a partial upload needs a new version.

A merge that doesn't change the version publishes nothing.

## Preparing a release in a merge request

1. Set the version in the MR: `uv version 0.14.0` or `uv version --bump minor`
   (this also updates `uv.lock`). Commit `pyproject.toml` and `uv.lock`.
2. Move the `Unreleased` section of `CHANGELOG.rst` under the new version heading.
3. Verify: `uv run pytest`, `uv run ruff check`, `uv run ruff format --check`,
   `uv lock --check`, and `uv build` (inspect `dist/` contents, then delete `dist/`).
4. Commit and open the MR. Ask before pushing.

## Owner steps outside the repo

- The `publish` job needs a protected, masked `UV_PUBLISH_TOKEN` CI/CD variable
  (a PyPI token, read directly by `uv publish`); PyPI trusted publishing would
  replace it.
- `PROJECT_ACCESS_TOKEN` is no longer used (the job no longer pushes a version
  commit): delete it.

## Downstream

`scrud-django` consumes this package (and the public `scoped_rbac.cel` API). Call out
any change to `compile_expression`, `is_true`, `new_environment`, `function_decl` or
`InvalidExpression` in the changelog under **Changed**.
