"""Release checks used by the CI pipeline (.gitlab-ci.yml).

The version to release is set in the merge request (``uv version X.Y.Z`` or
``uv version --bump minor``); merging it to the default branch publishes it. It
must be a final release (``X.Y.Z``) and the next patch, minor or major version
after the target branch's and the latest final release on PyPI.

``check-bump BASE TARGET``
    Merge requests: if the MR changes the package (``src/scoped_rbac/``, or
    ``pyproject.toml`` outside the version and the dev-only parts, which are
    ``[dependency-groups]`` and ``[tool]`` except ``[tool.uv.build-backend]``)
    since ``BASE``, its version must be higher than the ``TARGET`` branch's
    version and than every release on PyPI, and the next patch, minor or major
    one. A change to the version itself is always checked this way, even when
    nothing else changed.

``needs-release``
    Default branch: exit 0 if the version in ``pyproject.toml`` is not on PyPI
    yet (publish it); 10 if it is there with both its sdist and its wheel and
    the package is unchanged since its tag ``vX.Y.Z`` (nothing to release);
    11 if it is there but lacks one of the two (a partial upload); 12 if the
    package changed since that tag without a version bump (nothing would be
    published); 1 if the tag is missing, so the release can't be verified.
    Any other status is an error.

``create-release``
    Default branch: create the tag ``vX.Y.Z`` and a GitLab release for the
    current commit, unless they already exist for it; refuses a tag or release
    that points at another commit. Runs before the upload, so a failed upload
    can be retried while that commit is still the tip of the default branch.

Needs ``packaging`` (run with ``uv run --no-project --with packaging``).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tomllib
import urllib.error
import urllib.request
from typing import Any

from packaging.version import Version

PACKAGE = "django-scoped-rbac"
PACKAGE_PATHS = ("src/scoped_rbac/",)
# pyproject.toml sections that don't change what is published. Of [tool], only
# [tool.uv.build-backend] (module-name, source-exclude, ...) shapes the dist.
DEV_ONLY_SECTIONS = ("dependency-groups", "tool")
PUBLISHED_TOOL_PATH = ("uv", "build-backend")
ERROR_BODY_LIMIT = 500
PYPI = "https://pypi.org/pypi"
ALREADY_RELEASED = 10
PARTIAL_RELEASE = 11
UNRELEASED_CHANGES = 12


def version_of(pyproject: dict[str, Any]) -> Version:
    return Version(pyproject["project"]["version"])


def published_part(pyproject: dict[str, Any]) -> dict[str, Any]:
    """The pyproject.toml content that affects the package, minus the version."""
    part = {k: v for k, v in pyproject.items() if k not in DEV_ONLY_SECTIONS}
    part["project"] = {k: v for k, v in part["project"].items() if k != "version"}
    section: Any = pyproject.get("tool", {})
    for key in PUBLISHED_TOOL_PATH:
        section = section.get(key) if isinstance(section, dict) else None
    if section is not None:
        part["tool.uv.build-backend"] = section
    return part


def bump_required(
    changed_paths: list[str], old: dict[str, Any], new: dict[str, Any]
) -> bool:
    """Whether a change to these paths and pyproject.toml needs a new version."""
    if any(path.startswith(PACKAGE_PATHS) for path in changed_paths):
        return True
    return published_part(old) != published_part(new)


def is_final(version: Version) -> bool:
    """Whether ``version`` is a plain ``X.Y.Z`` (no epoch, pre/post/dev/local)."""
    return (
        len(version.release) == 3
        and version.epoch == 0
        and not (version.is_prerelease or version.is_postrelease or version.local)
    )


def bump_error(new: Version, target: Version, released: list[Version]) -> str | None:
    """Why ``new`` can't be released after ``target`` and ``released``, if so."""
    if not is_final(new):
        return f"{new} is not a final release; use a plain X.Y.Z version."
    if new in released:
        return f"{PACKAGE} {new} is already on PyPI."
    if new <= target:
        return f"{new} is not higher than the target branch's version ({target})."
    latest = max((v for v in released if is_final(v)), default=None)
    if latest is not None and new <= latest:
        return f"{new} is not higher than the latest release on PyPI ({latest})."
    base = max(target, latest) if latest is not None else target
    major, minor, patch = base.release
    allowed = [
        Version(f"{major}.{minor}.{patch + 1}"),
        Version(f"{major}.{minor + 1}.0"),
        Version(f"{major + 1}.0.0"),
    ]
    if new not in allowed:
        return (
            f"{new} skips versions: after {base} the next release must be "
            f"{allowed[0]}, {allowed[1]} or {allowed[2]}."
        )
    return None


def with_body(error: urllib.error.HTTPError) -> urllib.error.HTTPError:
    """``error`` with the (truncated) response body in its message, closed.

    The server's explanation is in the body; the headers are left out, as the
    request's may carry a token.
    """
    try:
        body = error.read(ERROR_BODY_LIMIT + 1).decode("utf-8", "replace").strip()
    except Exception:  # an unreadable body must not hide the status
        body = ""
    finally:
        error.close()
    if len(body) > ERROR_BODY_LIMIT:
        body = body[:ERROR_BODY_LIMIT] + "..."
    detail = f"{error.msg}: {body}" if body else error.msg
    return urllib.error.HTTPError(error.url, error.code, detail, error.hdrs, None)


def fetch_json(request: str | urllib.request.Request) -> Any:
    """The JSON at ``request``; an HTTP error carries the response body."""
    try:
        with urllib.request.urlopen(request, timeout=30) as resp:
            return json.load(resp)
    except urllib.error.HTTPError as error:
        raise with_body(error) from None


def released_versions() -> list[Version]:
    try:
        releases = fetch_json(f"{PYPI}/{PACKAGE}/json")["releases"]
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return []
        raise
    return [Version(v) for v, files in releases.items() if files]


def release_filenames(version: Version) -> list[str] | None:
    """The file names PyPI has for ``version``, or None if it isn't released."""
    try:
        data = fetch_json(f"{PYPI}/{PACKAGE}/{version}/json")
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        raise
    return [file["filename"] for file in data.get("urls", [])]


def is_released(version: Version) -> bool:
    return release_filenames(version) is not None


def missing_files(filenames: list[str]) -> list[str]:
    """Which of the sdist and the wheel a release's files lack."""
    missing = []
    if not any(name.endswith(".tar.gz") for name in filenames):
        missing.append("sdist (.tar.gz)")
    if not any(name.endswith(".whl") for name in filenames):
        missing.append("wheel (.whl)")
    return missing


def git(*args: str) -> str:
    try:
        return subprocess.run(
            ["git", *args], check=True, capture_output=True, text=True
        ).stdout
    except subprocess.CalledProcessError as error:
        stderr = (error.stderr or "").strip()
        raise RuntimeError(
            f"git {' '.join(args)} failed ({error.returncode}): {stderr}"
        ) from None


def remote_tag_commit(tag: str) -> str | None:
    """The commit the tag points at on ``origin``, or None if it has no such tag."""
    ref = f"refs/tags/{tag}"
    commits = {}
    for line in git("ls-remote", "origin", ref, f"{ref}^{{}}").splitlines():
        sha, _, name = line.partition("\t")
        commits[name] = sha
    # An annotated tag lists the tag object, then its commit as ``^{}``.
    return commits.get(f"{ref}^{{}}") or commits.get(ref)


def pyproject_at(ref: str | None) -> dict[str, Any]:
    if ref is None:
        with open("pyproject.toml", "rb") as f:
            return tomllib.load(f)
    return tomllib.loads(git("show", f"{ref}:pyproject.toml"))


def check_bump(base: str, target: str) -> int:
    changed = git("diff", "--name-only", base, "HEAD").split()
    old, new = pyproject_at(base), pyproject_at(None)
    version = version_of(new)
    # A changed version is always validated: a release MR may change nothing else.
    if version == version_of(old) and not bump_required(changed, old, new):
        print(f"No package changes since {base}; no version bump needed.")
        return 0
    error = bump_error(version, version_of(pyproject_at(target)), released_versions())
    if error:
        if not bump_required(changed, old, new):
            print("This merge request changes the version, but it cannot be released:")
        else:
            print(
                "This merge request changes the package, so it must bump the version."
            )
        print(error)
        print("Set the release version with e.g. `uv version --bump minor` or")
        print("`uv version 1.2.0`, and commit pyproject.toml and uv.lock.")
        return 1
    print(f"Version {version} will be published when this is merged.")
    return 0


def verify_released(version: Version) -> int:
    """Whether the package still equals the one released as ``version``."""
    tag = f"v{version}"
    sha = remote_tag_commit(tag)
    if sha is None:
        print(f"{PACKAGE} {version} is on PyPI, but origin has no tag {tag}, so the")
        print("release can't be verified against its tag. Create the tag for the")
        print("commit that was published, or release a new version.")
        return 1
    # The CI clone is shallow; a two-dot diff needs only both trees.
    git("fetch", "-q", "origin", sha)
    changed = git("diff", "--name-only", sha, "HEAD").split()
    if bump_required(changed, pyproject_at(sha), pyproject_at(None)):
        print(f"The package changed since {tag} without a version bump, so nothing")
        print(f"would be published. Release a new version above {version}.")
        return UNRELEASED_CHANGES
    print(f"{PACKAGE} {version} is already on PyPI; nothing to release.")
    return ALREADY_RELEASED


def needs_release() -> int:
    version = version_of(pyproject_at(None))
    filenames = release_filenames(version)
    if filenames is not None:
        missing = missing_files(filenames)
        if missing:
            print(f"{PACKAGE} {version} is on PyPI but its {' and '.join(missing)}")
            print("is missing (a partial upload). Upload it by hand, or release a")
            print("new version.")
            return PARTIAL_RELEASE
        return verify_released(version)
    print(f"{PACKAGE} {version} is not on PyPI yet; releasing it.")
    return 0


def gitlab(method: str, path: str, body: dict[str, Any] | None = None) -> Any:
    request = urllib.request.Request(
        f"{os.environ['CI_API_V4_URL']}/projects/{os.environ['CI_PROJECT_ID']}{path}",
        method=method,
        data=None if body is None else json.dumps(body).encode(),
        headers={
            "JOB-TOKEN": os.environ["CI_JOB_TOKEN"],
            "Content-Type": "application/json",
        },
    )
    return fetch_json(request)


def create_release() -> int:
    version = version_of(pyproject_at(None))
    tag, sha = f"v{version}", os.environ["CI_COMMIT_SHA"]
    try:
        existing = gitlab("GET", f"/releases/{tag}")
    except urllib.error.HTTPError as error:
        if error.code != 404:
            raise
    else:
        if existing["commit"]["id"] != sha:
            print(f"Release {tag} already exists for {existing['commit']['id']},")
            print(f"not {sha}. Bump the version or delete that release and tag.")
            return 1
        print(f"Release {tag} already exists for this commit.")
        return 0
    # No release, but the tag may exist: POST /releases would attach to it, and
    # the wheel (built from this commit) would not match the tag. Read it with
    # git: before GitLab 18.8 the job-token API answers 404 for unauthorized reads.
    tagged = remote_tag_commit(tag)
    if tagged is not None and tagged != sha:
        print(f"Tag {tag} already exists for {tagged},")
        print(f"not {sha}. Bump the version or delete that tag.")
        return 1
    gitlab(
        "POST",
        "/releases",
        {
            "name": tag,
            "tag_name": tag,
            "ref": sha,
            "description": (
                f"PyPI: https://pypi.org/project/{PACKAGE}/{version}/\n\n"
                "See CHANGELOG.rst for the changes."
            ),
        },
    )
    print(f"Created tag and release {tag} for {sha}.")
    return 0


def main(argv: list[str]) -> int:
    match argv:
        case ["check-bump", base, target]:
            return check_bump(base, target)
        case ["needs-release"]:
            return needs_release()
        case ["create-release"]:
            return create_release()
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
