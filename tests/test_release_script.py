"""Tests for scripts/release.py, the CI release checks."""

import importlib.util
import io
import json
import subprocess
import urllib.error
from pathlib import Path

import pytest

pytest.importorskip("tomllib")  # the script needs Python 3.11+ (CI runs it on 3.12)
from packaging.version import Version  # noqa: E402

_PATH = Path(__file__).resolve().parents[1] / "scripts" / "release.py"
_spec = importlib.util.spec_from_file_location("release_script", _PATH)
release = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(release)


def http_error(code, body=b""):
    return urllib.error.HTTPError("https://x", code, "error", {}, io.BytesIO(body))


def pyproject(version="1.0.0", deps=(), dev=("pytest",), tool=None):
    return {
        "project": {
            "name": "django-scoped-rbac",
            "version": version,
            "dependencies": list(deps),
        },
        "dependency-groups": {"dev": list(dev)},
        "tool": tool or {"uv": {"build-backend": {"module-root": ""}}},
        "build-system": {"requires": ["uv_build"], "build-backend": "uv_build"},
    }


# --- bump_required -----------------------------------------------------------


@pytest.mark.parametrize(
    "paths, expected",
    [
        (["src/scoped_rbac/fastapi.py"], True),
        (["src/scoped_rbac/__init__.py", "docs/index.rst"], True),
        (["docs/source/index.rst", "README.rst", ".gitlab-ci.yml"], False),
        (["tests/test_conditional.py", "examples/fastapi/api.py"], False),
        (["scripts/release.py", "uv.lock"], False),
        ([], False),
    ],
)
def test_bump_required_by_paths(paths, expected):
    assert release.bump_required(paths, pyproject(), pyproject()) is expected


def test_bump_required_by_published_metadata():
    old = pyproject()
    assert release.bump_required(["pyproject.toml"], old, pyproject(deps=["x"]))
    changed = pyproject()
    changed["project"]["description"] = "new"
    assert release.bump_required(["pyproject.toml"], old, changed)
    changed = pyproject()
    changed["build-system"]["requires"] = ["uv_build>=1"]
    assert release.bump_required(["pyproject.toml"], old, changed)


def test_dev_only_pyproject_changes_need_no_bump():
    old = pyproject()
    assert not release.bump_required(["pyproject.toml"], old, pyproject(dev=["x"]))
    assert not release.bump_required(
        ["pyproject.toml"],
        old,
        pyproject(tool={"uv": {"build-backend": {"module-root": ""}}, "pytest": {}}),
    )
    # The version itself is not a package change.
    assert not release.bump_required(["pyproject.toml"], old, pyproject("2.0.0"))


# --- build-backend settings are published -------------------------------------


def test_build_backend_settings_count_as_published():
    old = pyproject()
    changed = pyproject(tool={"uv": {"build-backend": {"module-root": "src"}}})
    assert release.bump_required(["pyproject.toml"], old, changed)
    changed = pyproject(tool={"uv": {"build-backend": {"source-exclude": ["x"]}}})
    assert release.bump_required(["pyproject.toml"], old, changed)


def test_other_tool_settings_stay_dev_only():
    old = pyproject()
    other = pyproject(
        tool={"uv": {"build-backend": {"module-root": ""}, "sources": {"a": 1}}}
    )
    assert not release.bump_required(["pyproject.toml"], old, other)
    other = pyproject(
        tool={"uv": {"build-backend": {"module-root": ""}}, "ruff": {"x": 1}}
    )
    assert not release.bump_required(["pyproject.toml"], old, other)


# --- bump_error --------------------------------------------------------------


def versions(*values):
    return [Version(v) for v in values]


@pytest.mark.parametrize(
    "new, target, released",
    [
        ("0.4.0", "0.3.0", ("0.2.0",)),
        ("1.0.0", "0.3.0", ("0.2.0",)),
        ("0.3.0", "0.2.0", ()),  # nothing on PyPI yet
        ("0.3.1", "0.3.0", ("0.2.0", "0.3.0")),
        # base 0.13.2 (the target, or the latest on PyPI)
        ("0.13.3", "0.13.2", ("0.13.2",)),
        ("0.14.0", "0.13.2", ("0.13.2",)),
        ("1.0.0", "0.13.2", ("0.13.2",)),
        ("0.14.0", "0.13.0", ("0.13.2",)),
        ("0.14.0", "0.13.2", ("0.13.2", "0.15.0rc1")),  # pre-releases are ignored
    ],
)
def test_bump_ok(new, target, released):
    assert (
        release.bump_error(Version(new), Version(target), versions(*released)) is None
    )


@pytest.mark.parametrize(
    "new, target, released, message",
    [
        ("0.3.0", "0.3.0", ("0.2.0",), "not higher than the target"),
        ("0.2.9", "0.3.0", ("0.2.0",), "not higher than the target"),
        ("0.3.0", "0.2.0", ("0.2.0", "0.3.0"), "already on PyPI"),
        ("0.2.5", "0.2.0", ("0.3.0",), "not higher than the latest release"),
        ("0.13.4", "0.13.2", ("0.13.2",), "0.13.3, 0.14.0 or 1.0.0"),
        ("0.140.0", "0.13.2", ("0.13.2",), "0.13.3, 0.14.0 or 1.0.0"),
        ("13.0.0", "0.13.2", ("0.13.2",), "0.13.3, 0.14.0 or 1.0.0"),
        ("0.15.0", "0.13.2", ("0.13.2",), "0.13.3, 0.14.0 or 1.0.0"),
        ("0.14.1", "0.13.2", ("0.13.2",), "0.13.3, 0.14.0 or 1.0.0"),
        ("0.14.1", "0.13.0", ("0.13.2",), "0.13.3, 0.14.0 or 1.0.0"),  # PyPI leads
        ("0.14.0rc1", "0.13.2", ("0.13.2",), "final release"),
        ("0.14.0+x", "0.13.2", ("0.13.2",), "final release"),
        ("0.14.0.post1", "0.13.2", ("0.13.2",), "final release"),
        ("0.14.0.dev1", "0.13.2", ("0.13.2",), "final release"),
        ("0.14", "0.13.2", ("0.13.2",), "final release"),
        ("1!0.14.0", "0.13.2", ("0.13.2",), "final release"),
    ],
)
def test_bump_rejected(new, target, released, message):
    error = release.bump_error(Version(new), Version(target), versions(*released))
    assert message in error


# --- commands ----------------------------------------------------------------


@pytest.fixture
def repo(monkeypatch):
    """Fake git, pyproject.toml files and PyPI for the commands.

    BASE, TARGET and HEAD differ in version and dependencies, so reading the
    wrong ref gives a different answer. Every git call and ref is recorded.
    """
    state = {
        "changed": ["src/scoped_rbac/fastapi.py"],
        "base": pyproject("0.2.5", deps=["base-dep"]),
        "target": pyproject("0.3.0", deps=["target-dep"]),
        "head": pyproject("0.4.0", deps=["head-dep"]),
        "released": versions("0.2.0", "0.3.0"),
        "files": ["django_scoped_rbac-0.3.0.tar.gz", "django_scoped_rbac-0.3.0.whl"],
        "tagged": pyproject("0.3.0", deps=["head-dep"]),  # at any tag's commit
        "tags": {},  # tag -> commit it points at on origin
        "git": [],
        "refs": [],
    }

    def fake_git(*args):
        state["git"].append(args)
        return "\n".join(state["changed"])

    def fake_remote_tag_commit(tag):
        return state["tags"].get(tag)

    def fake_pyproject_at(ref):
        state["refs"].append(ref)
        pyprojects = {
            None: state["head"],
            "BASE": state["base"],
            "TARGET": state["target"],
        }
        return pyprojects.get(ref) or state["tagged"]

    monkeypatch.setattr(release, "git", fake_git)
    monkeypatch.setattr(release, "pyproject_at", fake_pyproject_at)
    monkeypatch.setattr(release, "remote_tag_commit", fake_remote_tag_commit)
    monkeypatch.setattr(release, "released_versions", lambda: state["released"])
    monkeypatch.setattr(
        release,
        "release_filenames",
        lambda v: state["files"] if v in state["released"] else None,
    )
    return state


def test_check_bump_passes_with_a_new_version(repo, capsys):
    assert release.main(["check-bump", "BASE", "TARGET"]) == 0
    assert "0.4.0 will be published" in capsys.readouterr().out
    assert ("diff", "--name-only", "BASE", "HEAD") in repo["git"]
    assert set(repo["refs"]) == {None, "BASE", "TARGET"}


def test_check_bump_compares_with_the_target_branch_version(repo, capsys):
    repo["head"] = pyproject("0.3.0", deps=["head-dep"])  # equals TARGET, > BASE
    repo["released"] = versions("0.2.0")
    assert release.main(["check-bump", "BASE", "TARGET"]) == 1
    assert "not higher than the target" in capsys.readouterr().out


def test_check_bump_fails_without_a_bump(repo, capsys):
    repo["head"] = pyproject("0.3.0")
    assert release.main(["check-bump", "BASE", "TARGET"]) == 1
    out = capsys.readouterr().out
    assert "must bump the version" in out and "uv version --bump" in out


def test_check_bump_skips_non_package_changes(repo, capsys):
    repo["changed"] = ["docs/source/index.rst"]
    repo["head"] = pyproject("0.2.5", deps=["base-dep"])  # unchanged from BASE
    assert release.main(["check-bump", "BASE", "TARGET"]) == 0
    assert "no version bump needed" in capsys.readouterr().out


def version_only(repo, version):
    repo["changed"] = ["pyproject.toml", "uv.lock"]
    repo["head"] = pyproject(version, deps=["base-dep"])  # same as BASE otherwise


def test_check_bump_rejects_a_version_only_downgrade(repo, capsys):
    version_only(repo, "0.1.0")
    assert release.main(["check-bump", "BASE", "TARGET"]) == 1
    out = capsys.readouterr().out
    assert "not higher than the target" in out
    assert out.startswith("This merge request changes the version, but")
    assert "changes the package" not in out


def test_check_bump_rejects_a_version_only_bump_below_pypi(repo, capsys):
    repo["target"] = pyproject("0.2.0", deps=["base-dep"])
    repo["released"] = versions("0.2.0", "0.5.0")
    version_only(repo, "0.3.0")
    assert release.main(["check-bump", "BASE", "TARGET"]) == 1
    assert "not higher than the latest release" in capsys.readouterr().out


def test_check_bump_accepts_a_valid_version_only_bump(repo, capsys):
    version_only(repo, "0.4.0")
    assert release.main(["check-bump", "BASE", "TARGET"]) == 0
    assert "0.4.0 will be published" in capsys.readouterr().out


def test_needs_release(repo):
    assert release.main(["needs-release"]) == 0
    repo["head"] = repo["tagged"] = pyproject("0.3.0")
    repo["changed"] = []
    repo["tags"]["v0.3.0"] = "tagsha"
    assert release.main(["needs-release"]) == release.ALREADY_RELEASED


def test_needs_release_fails_when_a_released_version_lacks_the_wheel(repo, capsys):
    repo["head"] = pyproject("0.3.0")
    repo["files"] = ["django_scoped_rbac-0.3.0.tar.gz"]
    assert release.main(["needs-release"]) == release.PARTIAL_RELEASE
    out = capsys.readouterr().out
    assert "wheel" in out and "missing" in out and "by hand" in out


def test_needs_release_fails_when_a_released_version_lacks_the_sdist(repo, capsys):
    repo["head"] = pyproject("0.3.0")
    repo["files"] = ["django_scoped_rbac-0.3.0-py3-none-any.whl"]
    assert release.main(["needs-release"]) == release.PARTIAL_RELEASE
    assert "sdist" in capsys.readouterr().out


def test_needs_release_accepts_a_complete_release(repo):
    repo["head"] = pyproject("0.3.0")
    repo["files"] = [
        "django_scoped_rbac-0.3.0.tar.gz",
        "django_scoped_rbac-0.3.0-py3-none-any.whl",
    ]
    repo["tagged"], repo["changed"] = repo["head"], []
    repo["tags"]["v0.3.0"] = "tagsha"
    assert release.main(["needs-release"]) == release.ALREADY_RELEASED


def released_at_tag(repo):
    repo["head"] = pyproject("0.3.0", deps=["head-dep"])
    repo["tags"]["v0.3.0"] = "tagsha"
    repo["changed"] = []


def test_needs_release_refuses_a_released_version_without_a_tag(repo, capsys):
    repo["head"] = pyproject("0.3.0")
    assert release.main(["needs-release"]) == 1
    out = " ".join(capsys.readouterr().out.split())
    assert "v0.3.0" in out and "can't be verified" in out


def test_needs_release_accepts_an_unchanged_package_since_the_tag(repo, capsys):
    released_at_tag(repo)
    repo["changed"] = ["docs/index.rst", "tests/test_x.py"]
    assert release.main(["needs-release"]) == release.ALREADY_RELEASED
    assert ("fetch", "-q", "origin", "tagsha") in repo["git"]
    assert ("diff", "--name-only", "tagsha", "HEAD") in repo["git"]
    assert "nothing to release" in capsys.readouterr().out


def test_needs_release_refuses_a_package_change_since_the_tag(repo, capsys):
    released_at_tag(repo)
    repo["changed"] = ["src/scoped_rbac/policy.py"]
    assert release.main(["needs-release"]) == release.UNRELEASED_CHANGES == 12
    out = " ".join(capsys.readouterr().out.split())
    assert "changed since v0.3.0" in out and "nothing would be published" in out


def test_needs_release_refuses_a_published_pyproject_change_since_the_tag(repo):
    released_at_tag(repo)
    repo["tagged"] = pyproject("0.3.0", deps=["old-dep"])
    repo["changed"] = ["pyproject.toml"]
    assert release.main(["needs-release"]) == release.UNRELEASED_CHANGES


def test_needs_release_ignores_version_and_dev_changes_since_the_tag(repo):
    released_at_tag(repo)
    repo["tagged"] = pyproject("0.2.9", deps=["head-dep"], dev=["old-dev"])
    repo["changed"] = ["pyproject.toml", "uv.lock"]
    assert release.main(["needs-release"]) == release.ALREADY_RELEASED


def test_unknown_command_prints_usage(capsys):
    assert release.main(["nope"]) == 2
    assert "check-bump" in capsys.readouterr().err


@pytest.fixture
def gitlab(repo, monkeypatch):
    calls = []
    existing = {}
    monkeypatch.setenv("CI_COMMIT_SHA", "abc123")

    def fake(method, path, body=None):
        calls.append((method, path, body))
        if method == "GET":
            if path in existing:
                return existing[path]
            raise http_error(404)
        return {}

    monkeypatch.setattr(release, "gitlab", fake)
    return calls, existing


def test_create_release_creates_tag_and_release(gitlab):
    calls, _ = gitlab
    assert release.main(["create-release"]) == 0
    assert [c[:2] for c in calls[:-1]] == [("GET", "/releases/v0.4.0")]
    method, path, body = calls[-1]
    assert (method, path) == ("POST", "/releases")
    assert body["tag_name"] == "v0.4.0" and body["ref"] == "abc123"
    assert body["description"] == (
        "PyPI: https://pypi.org/project/django-scoped-rbac/0.4.0/\n\n"
        "See CHANGELOG.rst for the changes."
    )


def test_create_release_is_idempotent_for_the_same_commit(gitlab):
    calls, existing = gitlab
    existing["/releases/v0.4.0"] = {"commit": {"id": "abc123"}}
    assert release.main(["create-release"]) == 0
    assert [c[0] for c in calls] == ["GET"]


def test_create_release_refuses_a_tag_on_another_commit(gitlab, capsys):
    calls, existing = gitlab
    existing["/releases/v0.4.0"] = {"commit": {"id": "def456"}}
    assert release.main(["create-release"]) == 1
    assert [c[0] for c in calls] == ["GET"]
    assert "already exists for def456" in capsys.readouterr().out


def test_create_release_refuses_a_stray_tag_on_another_commit(gitlab, repo, capsys):
    calls, _ = gitlab
    repo["tags"]["v0.4.0"] = "def456"
    assert release.main(["create-release"]) == 1
    assert "POST" not in [c[0] for c in calls]
    out = capsys.readouterr().out
    assert "v0.4.0" in out and "def456" in out and "abc123" in out


def test_create_release_accepts_a_tag_on_this_commit_without_a_release(gitlab, repo):
    calls, _ = gitlab
    repo["tags"]["v0.4.0"] = "abc123"
    assert release.main(["create-release"]) == 0
    assert calls[-1][:2] == ("POST", "/releases")


def test_create_release_raises_other_api_errors(gitlab, monkeypatch):
    def fail(method, path, body=None):
        raise http_error(403)

    monkeypatch.setattr(release, "gitlab", fail)
    with pytest.raises(urllib.error.HTTPError) as info:
        release.main(["create-release"])
    assert info.value.code == 403


def test_create_release_propagates_a_failed_release_post(gitlab, monkeypatch, capsys):
    def fake(method, path, body=None):
        if method == "GET":
            raise http_error(404)
        raise http_error(409)

    monkeypatch.setattr(release, "gitlab", fake)
    with pytest.raises(urllib.error.HTTPError) as info:
        release.main(["create-release"])
    assert info.value.code == 409
    assert "Created" not in capsys.readouterr().out


def test_create_release_raises_tag_lookup_errors(gitlab, repo, monkeypatch):
    def fail(tag):
        raise RuntimeError("git ls-remote failed")

    monkeypatch.setattr(release, "remote_tag_commit", fail)
    with pytest.raises(RuntimeError, match="ls-remote"):
        release.main(["create-release"])


# --- network functions, with a fake urlopen -------------------------------------


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


@pytest.fixture
def urlopen(monkeypatch):
    """Replace urllib.request.urlopen; ``routes`` maps a URL to a payload or code."""
    routes, requests = {}, []

    def fake(request, timeout=None):
        url = request if isinstance(request, str) else request.full_url
        requests.append(request)
        answer = routes[url]
        if isinstance(answer, int):
            raise http_error(answer, body=b'{"message": "upstream said no"}')
        return FakeResponse(json.dumps(answer).encode())

    monkeypatch.setattr(release.urllib.request, "urlopen", fake)
    return routes, requests


PYPI_JSON = "https://pypi.org/pypi/django-scoped-rbac/json"


def version_url(version):
    return f"https://pypi.org/pypi/django-scoped-rbac/{version}/json"


def test_released_versions_drops_versions_without_files(urlopen):
    routes, _ = urlopen
    routes[PYPI_JSON] = {"releases": {"0.1.0": [{"filename": "a"}], "0.2.0": []}}
    assert release.released_versions() == [Version("0.1.0")]


def test_released_versions_is_empty_when_the_project_is_unknown(urlopen):
    routes, _ = urlopen
    routes[PYPI_JSON] = 404
    assert release.released_versions() == []


def test_released_versions_raises_other_http_errors(urlopen):
    routes, _ = urlopen
    routes[PYPI_JSON] = 503
    with pytest.raises(urllib.error.HTTPError) as info:
        release.released_versions()
    assert info.value.code == 503


def test_is_released(urlopen):
    routes, _ = urlopen
    routes[version_url("0.3.0")] = {"urls": [{"filename": "x.whl"}]}
    routes[version_url("0.4.0")] = 404
    assert release.is_released(Version("0.3.0")) is True
    assert release.is_released(Version("0.4.0")) is False


def test_is_released_does_not_treat_a_server_error_as_released(urlopen):
    routes, _ = urlopen
    routes[version_url("0.3.0")] = 503
    with pytest.raises(urllib.error.HTTPError):
        release.is_released(Version("0.3.0"))


def test_release_filenames_lists_the_files_or_none(urlopen):
    routes, _ = urlopen
    routes[version_url("0.3.0")] = {
        "urls": [{"filename": "a.tar.gz"}, {"filename": "a.whl"}]
    }
    routes[version_url("0.4.0")] = 404
    assert release.release_filenames(Version("0.3.0")) == ["a.tar.gz", "a.whl"]
    assert release.release_filenames(Version("0.4.0")) is None


def test_http_errors_carry_the_response_body(urlopen):
    routes, _ = urlopen
    routes[PYPI_JSON] = 503
    with pytest.raises(urllib.error.HTTPError) as info:
        release.released_versions()
    assert "upstream said no" in str(info.value)


def test_http_error_bodies_are_truncated(monkeypatch):
    def fake(request, timeout=None):
        raise http_error(500, body=b"x" * 5000)

    monkeypatch.setattr(release.urllib.request, "urlopen", fake)
    with pytest.raises(urllib.error.HTTPError) as info:
        release.released_versions()
    assert len(str(info.value)) < 700


def test_gitlab_builds_the_request(monkeypatch, urlopen):
    routes, requests = urlopen
    monkeypatch.setenv("CI_API_V4_URL", "https://gl.example/api/v4")
    monkeypatch.setenv("CI_PROJECT_ID", "42")
    monkeypatch.setenv("CI_JOB_TOKEN", "s3cret")
    routes["https://gl.example/api/v4/projects/42/releases"] = {"ok": True}
    assert release.gitlab("POST", "/releases", {"tag_name": "v1"}) == {"ok": True}
    (request,) = requests
    assert request.get_method() == "POST"
    assert request.full_url == "https://gl.example/api/v4/projects/42/releases"
    assert request.get_header("Job-token") == "s3cret"
    assert json.loads(request.data) == {"tag_name": "v1"}


def test_gitlab_errors_include_the_body_but_not_the_token(monkeypatch, urlopen):
    routes, _ = urlopen
    monkeypatch.setenv("CI_API_V4_URL", "https://gl.example/api/v4")
    monkeypatch.setenv("CI_PROJECT_ID", "42")
    monkeypatch.setenv("CI_JOB_TOKEN", "s3cret")
    routes["https://gl.example/api/v4/projects/42/releases"] = 403
    with pytest.raises(urllib.error.HTTPError) as info:
        release.gitlab("POST", "/releases", {})
    assert "upstream said no" in str(info.value)
    assert "s3cret" not in str(info.value)


# --- git ---------------------------------------------------------------------


def test_git_failure_includes_stderr(monkeypatch):
    monkeypatch.chdir(Path(__file__).resolve().parents[1])
    with pytest.raises(RuntimeError) as info:
        release.git("show", "no-such-ref-for-release-test:pyproject.toml")
    assert "no-such-ref-for-release-test" in str(info.value)
    assert "fatal" in str(info.value)


def test_git_returns_stdout():
    assert release.git("--version").startswith("git version")


def fake_ls_remote(monkeypatch, output):
    calls = []

    def fake(*args):
        calls.append(args)
        return output

    monkeypatch.setattr(release, "git", fake)
    return calls


def test_remote_tag_commit_of_a_lightweight_tag(monkeypatch):
    calls = fake_ls_remote(monkeypatch, "aaa111\trefs/tags/v1.0.0\n")
    assert release.remote_tag_commit("v1.0.0") == "aaa111"
    assert calls == [("ls-remote", "origin", "refs/tags/v1.0.0", "refs/tags/v1.0.0^{}")]


def test_remote_tag_commit_peels_an_annotated_tag(monkeypatch):
    fake_ls_remote(
        monkeypatch, "tagobj\trefs/tags/v1.0.0\ncommit1\trefs/tags/v1.0.0^{}\n"
    )
    assert release.remote_tag_commit("v1.0.0") == "commit1"


def test_remote_tag_commit_is_none_for_an_absent_tag(monkeypatch):
    fake_ls_remote(monkeypatch, "")
    assert release.remote_tag_commit("v1.0.0") is None


def test_git_failure_message_without_a_repository(monkeypatch):
    def fail(*args, **kwargs):
        raise subprocess.CalledProcessError(128, args[0], stderr="fatal: nope\n")

    monkeypatch.setattr(release.subprocess, "run", fail)
    with pytest.raises(RuntimeError, match="fatal: nope"):
        release.git("status")


def test_script_runs_against_this_repository(monkeypatch):
    """The real pyproject.toml parses and the published part is computable."""
    monkeypatch.chdir(Path(__file__).resolve().parents[1])
    project = release.pyproject_at(None)
    assert release.version_of(project) >= Version("0.3.0")
    assert "version" not in release.published_part(project)["project"]
