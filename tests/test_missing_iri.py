"""#13: IsAuthorized denies (and logs) a view without ``resource_type_iri_for``."""

import logging

import pytest
from rest_framework.permissions import AllowAny
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.test import APIRequestFactory, force_authenticate
from rest_framework.views import APIView

from scoped_rbac import permissions
from scoped_rbac.permissions import IsAuthorized


class PlainView(APIView):
    permission_classes = [IsAuthorized]

    def get(self, request):
        return Response({"ok": True})


class OpenView(APIView):
    permission_classes = [AllowAny]

    def get(self, request):
        return Response({"ok": True})


@pytest.fixture(autouse=True)
def clear_reported():
    permissions._REPORTED_VIEW_CLASSES.clear()
    yield
    permissions._REPORTED_VIEW_CLASSES.clear()


@pytest.fixture
def local_staff(django_user_model):
    return django_user_model.objects.create(username="missing-iri-staff", is_staff=True)


def call(view_class, user=None, path="/plain/"):
    request = APIRequestFactory().get(path)
    if user is not None:
        force_authenticate(request, user=user)
    return view_class.as_view()(request)


@pytest.mark.parametrize("who", ["anonymous", "user", "staff"])
def test_view_without_iri_is_denied(who, user, local_staff, caplog):
    account = {"anonymous": None, "user": user, "staff": local_staff}[who]
    with caplog.at_level(logging.ERROR, logger="scoped_rbac"):
        response = call(PlainView, account)
    # Unauthenticated is 401 (with uniform errors), however the view denies.
    assert response.status_code == (401 if account is None else 403)
    records = [r for r in caplog.records if r.name == "scoped_rbac"]
    assert len(records) == 1
    assert records[0].levelno == logging.ERROR
    message = records[0].getMessage()
    assert "tests.test_missing_iri.PlainView" in message
    assert "/plain/" in message
    assert "AllowAny" in message


def test_missing_iri_is_logged_once_per_view_class(user, caplog):
    with caplog.at_level(logging.ERROR, logger="scoped_rbac"):
        responses = [call(PlainView, user) for _ in range(3)]
    assert [r.status_code for r in responses] == [403, 403, 403]
    assert len([r for r in caplog.records if r.name == "scoped_rbac"]) == 1


def test_allow_any_view_is_untouched(user, caplog):
    with caplog.at_level(logging.DEBUG, logger="scoped_rbac"):
        response = call(OpenView, user)
    assert response.status_code == 200
    assert [r for r in caplog.records if r.name == "scoped_rbac"] == []


def test_object_permission_without_iri_is_denied(user):
    request = Request(APIRequestFactory().get("/plain/"))
    request.user = user
    assert IsAuthorized().has_object_permission(request, PlainView(), object()) is False


@pytest.mark.django_db
def test_api_root_view_opts_out(client):
    assert client.get("/api/").status_code == 200


@pytest.mark.django_db
@pytest.mark.parametrize("authenticated", [False, True])
def test_library_has_no_api_root(authenticated, user, client, caplog):
    # scoped-rbac's own router has no API root (as its ninja API has none): a
    # 404 for everyone, without an error logged. OpenRouter keeps an open root
    # for projects' routers (test_api_root_view_opts_out).
    if authenticated:
        client.force_login(user)
    with caplog.at_level(logging.ERROR, logger="scoped_rbac"):
        response = client.get("/api/scoped-rbac/")
    assert response.status_code == 404
    assert [r for r in caplog.records if r.name == "scoped_rbac"] == []
