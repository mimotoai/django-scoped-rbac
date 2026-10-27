"""install_error_handlers on an API with an async operation: its 405 path runs
the session user's CSRF check (which may load the session from the database)
outside the event loop."""

import json

import pytest
from django.test import Client
from django.urls import path
from ninja import NinjaAPI

from scoped_rbac import problems
from scoped_rbac.ninja import install_error_handlers

pytestmark = [pytest.mark.urls(__name__), pytest.mark.django_db]

api = NinjaAPI(urls_namespace="test-ninja-async", docs_url=None)


@api.get("/thing/")
async def thing(request):
    return {"ok": True}


install_error_handlers(api)
urlpatterns = [path("async/", api.urls)]


def assert_problem(response, status, code):
    assert response.status_code == status, response.content
    assert response["Content-Type"] == problems.PROBLEM_JSON
    assert json.loads(response.content)["code"] == code


def test_async_operation_serves(user):
    c = Client()
    c.force_login(user)
    assert c.get("/async/thing/").json() == {"ok": True}


def test_async_405_for_a_session_user_is_the_problem(user):
    c = Client()
    c.force_login(user)

    response = c.delete("/async/thing/")

    assert_problem(response, 405, "method_not_allowed")
    assert response["Allow"] == "GET"


def test_async_405_without_csrf_token_is_403(user):
    c = Client(enforce_csrf_checks=True)
    c.force_login(user)

    response = c.delete("/async/thing/")

    assert_problem(response, 403, "permission_denied")
    assert json.loads(response.content)["detail"].startswith("CSRF Failed: ")


def test_async_405_anonymous(db):
    assert_problem(Client().delete("/async/thing/"), 405, "method_not_allowed")
