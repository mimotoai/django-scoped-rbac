import subprocess
import sys
from importlib.metadata import metadata

SETUP = (
    "import sys\n"
    "{blocks}"
    "import django; from django.conf import settings\n"
    "settings.configure(INSTALLED_APPS=['django.contrib.auth',"
    "'django.contrib.contenttypes','scoped_rbac'])\n"
    "django.setup()\n"
)


def run(blocked, body):
    blocks = "".join(f"sys.modules[{name!r}] = None\n" for name in blocked)
    return subprocess.run(
        [sys.executable, "-c", SETUP.format(blocks=blocks) + body],
        capture_output=True,
        text=True,
    )


def test_core_imports_without_either_framework():
    result = run(
        ["rest_framework", "ninja"],
        "import scoped_rbac.policy, scoped_rbac.cel, scoped_rbac.conf, "
        "scoped_rbac.models, scoped_rbac.registry, scoped_rbac.access, "
        "scoped_rbac.problems, scoped_rbac.iris, scoped_rbac.semantic, "
        "scoped_rbac.semantic_urls, scoped_rbac.checks",
    )
    assert result.returncode == 0, result.stderr


def test_rest_needs_drf_with_a_helpful_error():
    for mod in ("rest", "permissions", "filters", "serializers", "urls"):
        result = run(["rest_framework"], f"import scoped_rbac.{mod}")
        assert result.returncode != 0
        assert "ImportError" in result.stderr
        assert "django-scoped-rbac[drf]" in result.stderr, mod


def test_drf_modules_import_without_ninja():
    result = run(
        ["ninja"],
        "import scoped_rbac.rest, scoped_rbac.permissions, scoped_rbac.filters, "
        "scoped_rbac.serializers, scoped_rbac.urls",
    )
    assert result.returncode == 0, result.stderr


def test_metadata_declares_extras():
    extras = metadata("django-scoped-rbac").get_all("Provides-Extra")
    assert {"drf", "ninja"} <= set(extras)


def test_ninja_imports_without_drf():
    result = run(
        ["rest_framework"],
        "import scoped_rbac.ninja, scoped_rbac.ninja.api, scoped_rbac.ninja.schemas",
    )
    assert result.returncode == 0, result.stderr


def test_ninja_needs_ninja_with_a_helpful_error():
    result = run(["ninja"], "import scoped_rbac.ninja")
    assert result.returncode != 0
    assert "ImportError" in result.stderr
    assert "django-scoped-rbac[ninja]" in result.stderr


def test_version_is_the_distributions():
    from importlib.metadata import version

    import scoped_rbac

    assert scoped_rbac.__version__ == version("django-scoped-rbac")
