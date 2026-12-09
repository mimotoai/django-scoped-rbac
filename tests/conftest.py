import importlib.util
import os
import sys

import pytest

# `.fixtures` needs faker, and the tests of `tests/core` run with neither Django nor
# faker installed, so it is imported lazily, inside the fixtures that use it.


@pytest.fixture
def superuser(transactional_db, django_user_model):
    from .fixtures import create_user

    return create_user(django_user_model, is_super=True)


@pytest.fixture
def staff_user(transactional_db, django_user_model):
    from .fixtures import create_user

    return create_user(django_user_model, is_staff=True)


@pytest.fixture
def editor_user(transactional_db, django_user_model):
    from .fixtures import create_user

    return create_user(django_user_model)


@pytest.fixture
def not_authorized_user(transactional_db, django_user_model):
    from .fixtures import create_user

    return create_user(django_user_model)


@pytest.fixture(autouse=True)
def trace_function_is_kept():
    """A test that sets a trace function puts back the one before (such as
    coverage's, which would otherwise measure nothing for the rest of the run)."""
    before = sys.gettrace()
    yield
    assert sys.gettrace() is before, "the test changed the trace function"


@pytest.fixture(autouse=True)
def no_context_type_logged_yet():
    """Each test starts with no type of context logged as naming no context
    (``contexts`` logs each type once per process), whatever ran before it."""
    from scoped_rbac import contexts

    contexts._LOGGED_TYPES.clear()


@pytest.fixture
def multipart_parses(monkeypatch):
    """The multipart bodies Django parses (request.POST and request.FILES)."""
    from django.http import multipartparser

    parsed = []
    parse = multipartparser.MultiPartParser.parse

    def counted(self):
        parsed.append(self)
        return parse(self)

    monkeypatch.setattr(multipartparser.MultiPartParser, "parse", counted)
    return parsed


@pytest.fixture
def user(django_user_model):
    """A user without grants; tests grant what they need."""
    return django_user_model.objects.create(username="context-a-admin")


# `.helpers` imports Django models, so it is imported lazily, inside the fixtures
# that use it: this module is loaded before `pytest_configure` sets up Django.


@pytest.fixture
def ra_patcher_in_a(user):
    """`user` may PATCH and GET RoleAssignments in context A only; returns the
    user's own RoleAssignment (in A)."""
    from .helpers import RA, assign, make_role

    role = make_role({"http.PATCH": [RA], "http.GET": [RA]}, "A")
    return assign(user, role, "A")


@pytest.fixture
def read_replica():
    from .helpers import ReadReplicaRouter, installed_routers

    yield from installed_routers(ReadReplicaRouter())


@pytest.fixture
def other_database():
    from .helpers import OtherDatabaseRouter, installed_routers

    yield from installed_routers(OtherDatabaseRouter())


def pytest_addoption(parser):
    parser.addoption(
        "--no-pkgroot",
        action="store_true",
        default=False,
        help="Remove package root directory from sys.path, ensuring that "
        "rest_framework is imported from the installed site-packages. "
        "Used for testing the distribution.",
    )


def _default_database():
    """The ``default`` database: in-memory SQLite, or PostgreSQL at
    ``SCOPED_RBAC_TEST_PG_HOST`` (user ``postgres``, no password; the
    ``postgres``-marked tests need it: the CI job ``test-postgres``)."""
    host = os.environ.get("SCOPED_RBAC_TEST_PG_HOST")
    if not host:
        return {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}
    return {
        "ENGINE": "django.db.backends.postgresql",
        "HOST": host,
        "PORT": os.environ.get("SCOPED_RBAC_TEST_PG_PORT", "5432"),
        "USER": "postgres",
        "NAME": "scoped_rbac",
    }


def pytest_configure(config):
    if importlib.util.find_spec("django") is None:
        return  # the core-only run: tests/core needs no Django
    from django.conf import settings

    from .conformance.operators import OPERATORS as CONFORMANCE_OPERATORS

    settings.configure(
        DEBUG_PROPAGATE_EXCEPTIONS=True,
        # "other" and "replica" are separate in-memory databases for multi-database
        # tests. No routers are installed globally; tests opt in with
        # override_settings(DATABASE_ROUTERS=[...]). "replica" is deliberately not a
        # TEST MIRROR, so it never sees writes made to "default".
        DATABASES={
            "default": _default_database(),
            "other": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"},
            "replica": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"},
        },
        SITE_ID=1,
        SECRET_KEY="not very secret in tests",
        USE_I18N=True,
        STATIC_URL="/static/",
        ROOT_URLCONF="tests.urls",
        # scrudful 0.10 builds each HTTP Schema Resource without a request: its
        # relative links (the semantic documents) resolve against this.
        SCRUDFUL={"BASE_URL": "http://testserver"},
        MIDDLEWARE=(
            "django.middleware.common.CommonMiddleware",
            "django.contrib.sessions.middleware.SessionMiddleware",
            "django.middleware.csrf.CsrfViewMiddleware",
            "django.contrib.auth.middleware.AuthenticationMiddleware",
            "django.contrib.messages.middleware.MessageMiddleware",
        ),
        INSTALLED_APPS=(
            "django.contrib.admin",
            "django.contrib.auth",
            "django.contrib.contenttypes",
            "django.contrib.sessions",
            "django.contrib.sites",
            "django.contrib.messages",
            "django.contrib.staticfiles",
            "rest_framework",
            "rest_framework.authtoken",
            "scoped_rbac",
            "tests",
        ),
        PASSWORD_HASHERS=("django.contrib.auth.hashers.MD5PasswordHasher",),
        REST_FRAMEWORK={
            "DEFAULT_PERMISSION_CLASSES": [
                "scoped_rbac.permissions.IsAuthorized",
            ],
            "EXCEPTION_HANDLER": "scoped_rbac.rest.exception_handler",
            # The conformance suite's DRF mount (tests/urls.py) is namespaced, so
            # that detail URLs of its requests are reversed under it.
            "DEFAULT_VERSIONING_CLASS": "rest_framework.versioning.NamespaceVersioning",
        },
        SCOPED_RBAC={
            "POLICY_FOR_UNAUTHENTICATED": "tests.policy.policy_for_unauthenticated",
            "POLICY_FOR_STAFF": "tests.policy.policy_for_staff",
            # `istrue` is true for the resource `True`, and for a mapping whose "a"
            # is 3 (so that the merge property tests can see operators next to
            # CEL). These operators are also those of the conformance fixtures.
            "OPERATORS": CONFORMANCE_OPERATORS,
        },
    )

    try:
        import oauth_provider  # noqa
        import oauth2  # noqa
    except ImportError:
        pass
    else:
        settings.INSTALLED_APPS += ("oauth_provider",)

    try:
        import provider  # noqa
    except ImportError:
        pass
    else:
        settings.INSTALLED_APPS += ("provider", "provider.oauth2")

    # guardian is optional
    try:
        import guardian  # noqa
    except ImportError:
        pass
    else:
        settings.ANONYMOUS_USER_ID = -1
        settings.AUTHENTICATION_BACKENDS = (
            "django.contrib.auth.backends.ModelBackend",
            "guardian.backends.ObjectPermissionBackend",
        )
        settings.INSTALLED_APPS += ("guardian",)

    if config.getoption("--no-pkgroot"):
        sys.path.pop(0)

        # import scoped_rbac before pytest re-adds the package root directory.
        import scoped_rbac  # noqa

        package_dir = os.path.join(os.getcwd(), "scoped_rbac")
        assert not scoped_rbac.__file__.startswith(package_dir)

    try:
        import django  # noqa

        django.setup()
    except AttributeError:
        pass
