import subprocess
import sys
from importlib.metadata import metadata
from pathlib import Path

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


ROOT = Path(__file__).resolve().parents[1]


def test_policy_reads_django_settings_without_importing_conf():
    # Review focus 1: code that imports only scoped_rbac.policy, after
    # django.setup(), evaluates an Operator and a CEL Expression with the
    # operators and CEL functions of settings.SCOPED_RBAC.
    script = (
        "import django; from django.conf import settings\n"
        "settings.configure(INSTALLED_APPS=['django.contrib.auth',"
        "'django.contrib.contenttypes','scoped_rbac'],"
        "SCOPED_RBAC={'OPERATORS': 'tests.conformance.operators.OPERATORS',"
        "'CEL_FUNCTIONS': {'func1': 'tests.settings_example_1.func1'}})\n"
        "django.setup()\n"
        "from scoped_rbac.policy import Permission, RootPolicy, policy_from_json\n"
        "root = RootPolicy().add_policy(policy_from_json({'C': {"
        "'A': [{'T': {'condition': {'operator': 'istrue'}}}],"
        "'E': [{'T': '!func1(a, b)'}]}}))\n"
        "assert root.should_allow(Permission('A', 'T'), 'C', True)\n"
        "assert not root.should_allow(Permission('A', 'T'), 'C', False)\n"
        "assert root.should_allow(Permission('E', 'T'), 'C', {'a': 'x', 'b': 'y'})\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, cwd=ROOT
    )
    assert result.returncode == 0, result.stderr


def test_config_imports_and_configures_without_django():
    script = (
        "import sys\n"
        "sys.modules['django'] = None\n"
        "from scoped_rbac import config\n"
        "config.configure({'OPERATORS': 'tests.conformance.operators.OPERATORS'})\n"
        "assert 'istrue' in config.operators()\n"
        "assert config.conditional_list_max_rows() == 10_000\n"
        "config.configure({'OPERATORS': 'tests.no_such_module.OPERATORS'})\n"
        "try:\n"
        "    config.operators()\n"
        "except config.ConfigurationError:\n"
        "    pass\n"
        "else:\n"
        "    raise AssertionError('no ConfigurationError')\n"
        "assert not [m for m in sys.modules if m.startswith('django.')]\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, cwd=ROOT
    )
    assert result.returncode == 0, result.stderr


def test_the_neutral_modules_import_and_evaluate_without_any_framework():
    script = (
        "import sys\n"
        "import scoped_rbac, scoped_rbac.bodies, scoped_rbac.cel, "
        "scoped_rbac.config, scoped_rbac.contexts, scoped_rbac.definitions, "
        "scoped_rbac.engine, scoped_rbac.errors, scoped_rbac.policy, "
        "scoped_rbac.rbac_contexts, scoped_rbac.registry\n"
        "from scoped_rbac import config\n"
        "from scoped_rbac.policy import Decision, Expression, Operator\n"
        "def istrue(resource, configuration):\n"
        "    return resource is True\n"
        "config.configure({'OPERATORS': {'yes': istrue}})\n"
        "assert Operator({'operator': 'yes'}).evaluate_condition(True) == Decision.ALLOWED\n"
        "assert Operator({'operator': 'yes'}).evaluate_condition(False) != Decision.ALLOWED\n"
        "assert Expression('a == 1').evaluate_condition({'a': 1}) == Decision.ALLOWED\n"
        "assert Expression('a == 1').evaluate_condition({'a': 2}) != Decision.ALLOWED\n"
        "banned = ('django', 'rest_framework', 'ninja', 'scrudful')\n"
        "found = [m for m in sys.modules\n"
        "         if any(m == b or m.startswith(b + '.') for b in banned)]\n"
        "assert not found, found\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, cwd=ROOT
    )
    assert result.returncode == 0, result.stderr
