"""Resource and user IRIs (`scoped_rbac.iris`)."""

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


def test_role_iri_imports_no_front_end(monkeypatch):
    monkeypatch.setattr(iris, "ROLE_IRI_BUILDERS", [])
    assert iris.role_iri(object(), 1) is None


def test_first_builder_that_answers_wins(monkeypatch):
    monkeypatch.setattr(
        iris, "ROLE_IRI_BUILDERS", [lambda r, pk: None, lambda r, pk: f"x/{pk}"]
    )
    assert iris.role_iri(object(), 7) == "x/7"


def test_iris_module_does_not_import_a_front_end():
    import inspect

    source = inspect.getsource(iris)
    assert "from .serializers" not in source
    assert "from .ninja" not in source


def test_front_ends_register_role_iri_builders():
    import scoped_rbac.ninja.api  # noqa: F401
    import scoped_rbac.serializers  # noqa: F401

    assert len(iris.ROLE_IRI_BUILDERS) >= 2
