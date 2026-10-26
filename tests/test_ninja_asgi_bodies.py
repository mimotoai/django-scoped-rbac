"""
Under ASGI, Django's ``ASGIRequest`` reads the whole body whatever its
``Content-Length`` says (a chunked upload has none). scoped-rbac reads no body
then, as DRF does; ninja's typed body parameters must read the same (nothing),
not the body: ``install_error_handlers`` sets the API's parser to read bodies
as :func:`scoped_rbac.ninja.request_json` does.
"""

import io
import json

import pytest
from asgiref.sync import async_to_sync, iscoroutinefunction
from django.core.exceptions import ImproperlyConfigured
from django.core.handlers.asgi import ASGIRequest
from django.urls import resolve
from ninja import NinjaAPI
from ninja.parser import Parser

from scoped_rbac.ninja import install_error_handlers

from . import test_ninja_body_fail_closed as routes
from .helpers import EXAMPLE, grant
from .models import ExampleAccessControlledModel

pytestmark = pytest.mark.django_db

INTO_B = json.dumps({"rbac_context": "B", "name": "x"}).encode()


@pytest.fixture
def item(user):
    # May PUT only in "": a body moving the object to "B" must be refused.
    grant(user, {"http.PUT": [EXAMPLE], "http.GET": [EXAMPLE]}, "")
    return ExampleAccessControlledModel.objects.create(name="a", rbac_context="")


def asgi_put(user, path, body, content_length):
    """Call the view `path` resolves to with an ``ASGIRequest`` built as
    Django's ``ASGIHandler`` builds it."""
    headers = [(b"content-type", b"application/json")]
    if content_length is not None:
        headers.append((b"content-length", str(content_length).encode()))
    scope = {
        "type": "http",
        "method": "PUT",
        "path": path,
        "query_string": b"",
        "headers": headers,
        "server": ("testserver", 80),
    }
    request = ASGIRequest(scope, io.BytesIO(body))
    request.user = user
    request._dont_enforce_csrf_checks = True
    match = resolve(path, urlconf=routes.__name__)
    view = match.func
    if iscoroutinefunction(view):
        return async_to_sync(view)(request, *match.args, **match.kwargs)
    return view(request, *match.args, **match.kwargs)


@pytest.mark.parametrize("route", ["plain", "async", "saved"])
@pytest.mark.parametrize("content_length", [None, 0], ids=["missing", "zero"])
def test_a_body_without_content_length_is_not_read(user, item, route, content_length):
    response = asgi_put(user, f"/ninja/{route}/{item.pk}/", INTO_B, content_length)

    # No body, as DRF reads it: the payload's required name is missing.
    assert response.status_code == 400, response.content
    body = json.loads(response.content)
    assert (body["code"], list(body["errors"])) == ("invalid", ["name"])
    item.refresh_from_db()
    assert (item.rbac_context, item.name) == ("", "a")


@pytest.mark.parametrize("route", ["plain", "async", "saved"])
def test_a_body_with_its_content_length_is_checked(user, item, route):
    response = asgi_put(user, f"/ninja/{route}/{item.pk}/", INTO_B, len(INTO_B))

    assert response.status_code == 403, response.content
    item.refresh_from_db()
    assert item.rbac_context == ""


def test_install_error_handlers_refuses_a_custom_parser():
    class OwnParser(Parser):
        pass

    api = NinjaAPI(urls_namespace="own-parser", parser=OwnParser())

    with pytest.raises(ImproperlyConfigured, match="parser"):
        install_error_handlers(api)


def test_install_error_handlers_sets_the_parser_once():
    api = NinjaAPI(urls_namespace="default-parser")
    install_error_handlers(api)
    parser = api.parser

    install_error_handlers(api)

    assert api.parser is parser
    assert type(parser) is not Parser
