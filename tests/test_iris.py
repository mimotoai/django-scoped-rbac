"""Resource and user IRIs (`scoped_rbac.iris`)."""

import pytest
from rest_framework.test import APIRequestFactory

from scoped_rbac import conf, iris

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


def test_drf_role_detail_url_name_is_registered():
    import scoped_rbac.urls  # noqa: F401

    assert "role-detail" in iris.ROLE_DETAIL_URL_NAMES


@pytest.mark.django_db
def test_role_iri_from_other_mount_or_host():
    role = make_role({})
    request = request_for()
    drf = f"http://testserver/api/scoped-rbac/roles/{role.pk}/"

    assert iris.role_from_iri(request, drf) == role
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
