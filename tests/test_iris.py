"""Resource and user IRIs (`scoped_rbac.iris`)."""

import os

import pytest
from django.urls import include, path
from django.utils.timezone import now
from ninja import NinjaAPI
from rest_framework import viewsets
from rest_framework.permissions import AllowAny
from rest_framework.routers import SimpleRouter
from rest_framework.test import APIRequestFactory

from scoped_rbac import conf, iris
from scoped_rbac.models import Role

from . import urls as tests_urls
from .helpers import make_role


def request_for(host="testserver", secure=False):
    return APIRequestFactory().get("/", HTTP_HOST=host, secure=secure)


@pytest.mark.django_db
def test_default_user_iri_round_trip(django_user_model):
    user = django_user_model.objects.create(username="u")
    request = request_for()

    iri = iris.user_iri(request, user)

    assert iri == f"urn:scoped-rbac:user:{user.pk}"
    assert iris.user_from_iri(request, iri) == user


@pytest.mark.django_db
@pytest.mark.parametrize(
    "iri",
    [
        "urn:scoped-rbac:user:999",
        "urn:scoped-rbac:user:",
        "urn:scoped-rbac:user:not-a-pk",
        "urn:scoped-rbac:user:" + "9" * 40,
        "urn:scoped-rbac:role:1",
        "http://testserver/api/users/1/",
        "",
    ],
)
def test_default_user_from_iri_rejects_unknown(django_user_model, iri):
    django_user_model.objects.create(username="u", pk=1)
    assert iris.user_from_iri(request_for(), iri) is None


def custom_user_iri(request, user):
    return f"https://{request.get_host()}/people/{user.username}"


def custom_user_from_iri(request, iri):
    from django.contrib.auth import get_user_model

    prefix = f"https://{request.get_host()}/people/"
    if not iri.startswith(prefix):
        return None
    return get_user_model().objects.filter(username=iri[len(prefix) :]).first()


@pytest.mark.django_db
@pytest.mark.parametrize("by_path", [True, False])
def test_user_iri_hook(monkeypatch, django_user_model, by_path):
    hooks = (
        {
            "USER_IRI": "tests.test_iris.custom_user_iri",
            "USER_FROM_IRI": "tests.test_iris.custom_user_from_iri",
        }
        if by_path
        else {"USER_IRI": custom_user_iri, "USER_FROM_IRI": custom_user_from_iri}
    )
    monkeypatch.setattr(conf, "RESOLVED_SETTINGS", conf.Settings([hooks]))
    user = django_user_model.objects.create(username="alice")
    request = request_for()

    iri = iris.user_iri(request, user)

    assert iri == "https://testserver/people/alice"
    assert iris.user_from_iri(request, iri) == user
    assert iris.user_from_iri(request, f"urn:scoped-rbac:user:{user.pk}") is None


def test_absolute():
    assert (
        iris.absolute(request_for(), "/api/scoped-rbac/roles/1/")
        == "http://testserver/api/scoped-rbac/roles/1/"
    )


def test_role_detail_url_names_are_registered():
    import scoped_rbac.ninja.api  # noqa: F401
    import scoped_rbac.urls  # noqa: F401

    assert {"role-detail", "scoped-rbac-role-detail"} <= set(iris.ROLE_DETAIL_URL_NAMES)


@pytest.mark.django_db
def test_role_iri_from_other_mount_or_host():
    role = make_role({})
    request = request_for()
    drf = f"http://testserver/api/scoped-rbac/roles/{role.pk}/"

    assert iris.role_from_iri(request, drf) == role
    for mount in ("drf", "ninja"):
        assert (
            iris.role_from_iri(
                request, f"http://testserver/{mount}/scoped-rbac/roles/{role.pk}/"
            )
            == role
        )
    assert iris.role_from_iri(request, drf.replace("testserver", "TestServer")) == role
    # A foreign host or scheme is not a role of this API.
    assert iris.role_from_iri(request, drf.replace("testserver", "example.com")) is None
    assert iris.role_from_iri(request, drf.replace("http:", "https:")) is None
    assert iris.role_from_iri(request_for(secure=True), drf) is None
    # A URL of this API that is not a role's detail URL.
    assert (
        iris.role_from_iri(
            request, f"http://testserver/api/scoped-rbac/role-assignments/{role.pk}/"
        )
        is None
    )
    assert iris.role_from_iri(request, "http://testserver/no/such/path/") is None
    # A role detail URL of a role that does not exist.
    assert iris.role_from_iri(request, drf.replace(f"/{role.pk}/", "/999/")) is None
    assert iris.role_from_iri(request, drf.replace(f"/{role.pk}/", "/abc/")) is None
    big = drf.replace(f"/{role.pk}/", f"/{'9' * 40}/")
    assert iris.role_from_iri(request, big) is None
    assert iris.role_from_iri(request, drf + "?x=1") is None
    assert iris.role_from_iri(request, drf + "#x") is None
    assert iris.role_from_iri(request, "http://[::1/x") is None
    assert iris.role_from_iri(request, "/api/scoped-rbac/roles/1/") is None
    assert iris.role_from_iri(request, "not a url") is None


# Another app's routes named like scoped-rbac's role detail routes.


class OtherRoleViewSet(viewsets.ReadOnlyModelViewSet):
    queryset = Role.objects.all()
    permission_classes = [AllowAny]


other_drf = SimpleRouter()
other_drf.register("roles", OtherRoleViewSet, basename="role")

other_ninja = NinjaAPI(urls_namespace="other-ninja")


@other_ninja.get("roles/{pk}/", url_name="scoped-rbac-role-detail")
def other_role(request, pk: str):
    return {}


urlpatterns = tests_urls.urlpatterns + [
    path("other-drf/", include(other_drf.urls)),
    path("other-ninja/", other_ninja.urls),
]


@pytest.mark.urls("tests.test_iris")
@pytest.mark.django_db
@pytest.mark.parametrize("prefix", ["other-drf", "other-ninja"])
def test_role_iri_of_another_apps_route_with_the_same_name(prefix):
    role = make_role({})
    iri = f"http://testserver/{prefix}/roles/{role.pk}/"
    from django.urls import resolve

    assert resolve(f"/{prefix}/roles/{role.pk}/").url_name in (
        iris.ROLE_DETAIL_URL_NAMES
    )
    assert iris.role_from_iri(request_for(), iri) is None
    assert (
        iris.role_from_iri(
            request_for(), f"http://testserver/drf/scoped-rbac/roles/{role.pk}/"
        )
        == role
    )


NON_CANONICAL = ["0{pk}", "+{pk}", " {pk}", "{pk}_0", "{pk} ", "\u0661"]


@pytest.mark.django_db
@pytest.mark.parametrize("mount", ["drf", "ninja"])
@pytest.mark.parametrize("spelling", NON_CANONICAL)
def test_role_iri_with_a_non_canonical_pk_is_not_a_role(mount, spelling):
    role = Role.objects.create(pk=1, definition={}, modified_at=now(), etag="r")
    pk = spelling.format(pk=role.pk)
    # An IRI may hold the non-ASCII digit as it is; a space must be escaped.
    iri = f"http://testserver/{mount}/scoped-rbac/roles/{pk.replace(' ', '%20')}/"

    assert iris.role_from_iri(request_for(), iri) is None


@pytest.mark.django_db
@pytest.mark.parametrize("spelling", NON_CANONICAL)
def test_user_urn_with_a_non_canonical_pk_is_not_a_user(django_user_model, spelling):
    user = django_user_model.objects.create(username="u", pk=1)
    pk = spelling.format(pk=user.pk)

    assert iris.user_from_iri(request_for(), f"urn:scoped-rbac:user:{pk}") is None
    assert iris.user_from_iri(request_for(), f"urn:scoped-rbac:user:{user.pk}") == user


def test_role_iri_is_none_without_builders(monkeypatch):
    monkeypatch.setattr(iris, "ROLE_IRI_BUILDERS", [])
    assert iris.role_iri(object(), 1) is None


def test_role_iri_warns_once_when_no_builder_is_registered(monkeypatch, caplog):
    monkeypatch.setattr(iris, "ROLE_IRI_BUILDERS", [])
    monkeypatch.setattr(iris, "_warned_no_builders", False)
    with caplog.at_level("WARNING", logger=iris.logger.name):
        assert iris.role_iri(object(), 1) is None
        assert iris.role_iri(object(), 2) is None
    records = [r for r in caplog.records if r.name == iris.logger.name]
    assert len(records) == 1
    assert records[0].levelname == "WARNING"
    assert "role IRI builder" in records[0].getMessage()


def test_role_iri_does_not_warn_when_a_builder_is_registered(monkeypatch, caplog):
    monkeypatch.setattr(iris, "ROLE_IRI_BUILDERS", [lambda r, pk: None])
    monkeypatch.setattr(iris, "_warned_no_builders", False)
    with caplog.at_level("WARNING", logger=iris.logger.name):
        assert iris.role_iri(object(), 1) is None
    assert not caplog.records


def test_app_ready_registers_both_builders_drf_first(monkeypatch):
    # As in a process that imported neither serializers nor ninja.api after ready.
    from django.apps import apps

    drf, ninja = _real_builders()
    monkeypatch.setattr(iris, "ROLE_IRI_BUILDERS", [])
    apps.get_app_config("scoped_rbac").ready()
    assert iris.ROLE_IRI_BUILDERS == [drf, ninja]


def test_app_ready_skips_ninja_without_django_ninja(monkeypatch):
    # A top-level `ninja` module (the PyPI build tool) is not django-ninja.
    from django.apps import apps

    from scoped_rbac import apps as scoped_apps

    drf, _ = _real_builders()
    monkeypatch.setattr(scoped_apps, "_django_ninja_installed", lambda: False)
    monkeypatch.setattr(iris, "ROLE_IRI_BUILDERS", [])
    apps.get_app_config("scoped_rbac").ready()
    assert iris.ROLE_IRI_BUILDERS == [drf]


@pytest.mark.parametrize("blocked", ["rest_framework", "ninja"])
def test_app_ready_skips_a_front_end_an_import_finder_blocks(monkeypatch, blocked):
    # Test harnesses (scrud-django's among them) simulate a missing package with a
    # sys.meta_path finder whose find_spec raises ModuleNotFoundError; 0.13.2's
    # `try: import ... except ImportError` read that as not installed.
    from django.apps import apps

    from scoped_rbac import apps as scoped_apps

    drf, ninja = _real_builders()
    real_find_spec = scoped_apps.find_spec

    def find_spec(name, *args):
        if name == blocked:
            raise ModuleNotFoundError(f"blocked: {name}", name=name)
        return real_find_spec(name, *args)

    monkeypatch.setattr(scoped_apps, "find_spec", find_spec)
    monkeypatch.setattr(iris, "ROLE_IRI_BUILDERS", [])
    apps.get_app_config("scoped_rbac").ready()
    assert iris.ROLE_IRI_BUILDERS == ([ninja] if blocked == "rest_framework" else [drf])


def test_django_ninja_probe_reads_the_distribution(monkeypatch):
    from importlib.metadata import PackageNotFoundError

    from scoped_rbac import apps as scoped_apps

    assert scoped_apps._django_ninja_installed() is True

    def missing(name):
        raise PackageNotFoundError(name)

    monkeypatch.setattr(scoped_apps, "version", missing)
    assert scoped_apps._django_ninja_installed() is False


def test_first_builder_that_answers_wins(monkeypatch):
    monkeypatch.setattr(
        iris, "ROLE_IRI_BUILDERS", [lambda r, pk: None, lambda r, pk: f"x/{pk}"]
    )
    assert iris.role_iri(object(), 7) == "x/7"


def test_iris_module_imports_no_front_end():
    import ast
    import inspect
    import types

    forbidden = (
        "rest_framework",
        "ninja",
        "scoped_rbac.serializers",
        "scoped_rbac.ninja",
    )

    def is_forbidden(name):
        return any(name == f or name.startswith(f + ".") for f in forbidden)

    for node in ast.walk(ast.parse(inspect.getsource(iris))):
        if isinstance(node, ast.Import):
            names = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            base = "scoped_rbac" if node.level else ""
            module = node.module or ""
            full = f"{base}.{module}".strip(".") if node.level else module
            names = [full] + [f"{full}.{a.name}" for a in node.names]
        else:
            continue
        assert not any(is_forbidden(n) for n in names), names
    for value in vars(iris).values():
        if isinstance(value, types.ModuleType):
            assert not is_forbidden(value.__name__), value


class _Request:
    def __init__(self, drf):
        if drf:
            self.versioning_scheme = None


def _real_builders():
    from scoped_rbac import serializers
    from scoped_rbac.ninja import api

    return serializers._role_iri, api._role_iri


def test_front_ends_register_their_own_builders():
    drf, ninja = _real_builders()
    assert drf in iris.ROLE_IRI_BUILDERS
    assert ninja in iris.ROLE_IRI_BUILDERS


def test_each_builder_declines_the_other_front_ends_request(monkeypatch):
    from scoped_rbac import serializers
    from scoped_rbac.ninja import role_iri

    drf, ninja = _real_builders()
    monkeypatch.setattr(serializers, "resource_reverse", lambda *a, **k: "drf-url")
    monkeypatch.setattr(role_iri, "detail_iri", lambda *a, **k: "ninja-url")
    assert drf(_Request(drf=False), 1) is None
    assert ninja(_Request(drf=True), 1) is None
    assert drf(_Request(drf=True), 1) == "drf-url"
    assert ninja(_Request(drf=False), 1) == "ninja-url"


def test_role_iri_dispatch_with_both_real_builders(monkeypatch):
    from django.urls import NoReverseMatch

    from scoped_rbac import serializers
    from scoped_rbac.ninja import role_iri

    drf, ninja = _real_builders()
    monkeypatch.setattr(iris, "ROLE_IRI_BUILDERS", [drf, ninja])
    monkeypatch.setattr(role_iri, "detail_iri", lambda *a, **k: "ninja-url")

    def no_match(*a, **k):
        raise NoReverseMatch("role-detail")

    monkeypatch.setattr(serializers, "resource_reverse", no_match)
    # A DRF request whose reverse fails is None: it must not fall through to ninja.
    assert iris.role_iri(_Request(drf=True), 1) is None
    assert iris.role_iri(_Request(drf=False), 1) == "ninja-url"

    monkeypatch.setattr(serializers, "resource_reverse", lambda *a, **k: "drf-url")
    assert iris.role_iri(_Request(drf=True), 1) == "drf-url"


def test_exactly_one_ninja_builder_whatever_the_import_order():
    from scoped_rbac import ninja_iri
    from scoped_rbac.ninja import api, role_iri

    assert api._role_iri is ninja_iri._role_iri is role_iri._role_iri
    assert iris.ROLE_IRI_BUILDERS.count(api._role_iri) == 1
    assert iris.ROLE_IRI_BUILDERS.count(ninja_iri._role_iri) == 1


def test_ninja_builder_declines_a_drf_request_without_importing_ninja(monkeypatch):
    import builtins

    from scoped_rbac import ninja_iri

    real_import = builtins.__import__

    def no_ninja(name, *args, **kwargs):
        if name.startswith("scoped_rbac.ninja") or (
            name == "ninja" or name.startswith("ninja.")
        ):
            raise ImportError(name)
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", no_ninja)
    assert ninja_iri._role_iri(_Request(drf=True), 1) is None


def test_app_ready_imports_nothing_of_ninja_and_drf_still_gets_its_iri():
    import subprocess
    import sys
    import textwrap

    code = textwrap.dedent(
        """
        import sys
        import django
        from django.conf import settings
        settings.configure(
            SECRET_KEY="x",
            DATABASES={"default": {"ENGINE": "django.db.backends.sqlite3",
                                   "NAME": ":memory:"}},
            INSTALLED_APPS=[
                "django.contrib.auth",
                "django.contrib.contenttypes",
                "rest_framework",
                "scoped_rbac",
            ],
        )
        django.setup()
        from scoped_rbac import apps as scoped_apps, iris
        assert scoped_apps._django_ninja_installed()
        assert "scoped_rbac.ninja" not in sys.modules, "ready() imported ninja"
        assert len(iris.ROLE_IRI_BUILDERS) == 2, iris.ROLE_IRI_BUILDERS
        print("ok")
        """
    )
    result = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "ok"
