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
from django.test.client import BOUNDARY, MULTIPART_CONTENT, encode_multipart
from django.urls import resolve
from ninja import NinjaAPI
from ninja.compatibility.files import fix_request_files_middleware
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


def asgi_put(
    user,
    path,
    body,
    content_length,
    content_type="application/json",
    method="PUT",
    query=b"",
):
    """Call the view `path` resolves to with an ``ASGIRequest`` built as
    Django's ``ASGIHandler`` builds it, through ninja's
    ``fix_request_files_middleware`` (which gives a PUT its form fields)."""
    headers = [(b"content-type", content_type.encode())]
    if content_length is not None:
        headers.append((b"content-length", str(content_length).encode()))
    scope = {
        "type": "http",
        "method": method,
        "path": path,
        "query_string": query,
        "headers": headers,
        "server": ("testserver", 80),
    }
    request = ASGIRequest(scope, io.BytesIO(body))
    request.user = user
    request._dont_enforce_csrf_checks = True
    match = resolve(path, urlconf=routes.__name__)
    view = match.func
    if iscoroutinefunction(view):

        async def call(request):
            return await view(request, *match.args, **match.kwargs)

        return async_to_sync(fix_request_files_middleware(call))(request)
    return fix_request_files_middleware(
        lambda request: view(request, *match.args, **match.kwargs)
    )(request)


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


FORM_INTO_B = {"rbac_context": "B", "name": "x"}
FORMS = {
    "urlencoded": (
        b"rbac_context=B&name=x",
        "application/x-www-form-urlencoded",
    ),
    "multipart": (encode_multipart(BOUNDARY, FORM_INTO_B), MULTIPART_CONTENT),
}


@pytest.mark.parametrize("form", list(FORMS))
@pytest.mark.parametrize("route", ["form", "form-async"])
@pytest.mark.parametrize(
    "content_length", [None, 0, "length"], ids=["missing", "zero", "length"]
)
def test_form_fields_are_checked_whatever_the_content_length(
    user, item, form, route, content_length
):
    # The fields authorized are the fields ninja's Form parameters read
    # (request.POST), whatever the body's Content-Length says.
    body, content_type = FORMS[form]
    length = len(body) if content_length == "length" else content_length

    response = asgi_put(user, f"/ninja/{route}/{item.pk}/", body, length, content_type)

    item.refresh_from_db()
    assert (item.rbac_context, item.name) == ("", "a")
    assert response.status_code in (400, 403), response.content
    if response.status_code == 400:
        # No fields read (Django's multipart parser reads none for a
        # Content-Length of 0): none authorized either.
        assert json.loads(response.content)["code"] == "invalid"


@pytest.mark.parametrize("form", list(FORMS))
@pytest.mark.parametrize("route", ["form", "form-async"])
@pytest.mark.parametrize(
    "content_length", [None, 0, "length"], ids=["missing", "zero", "length"]
)
def test_a_created_forms_fields_are_checked_whatever_the_content_length(
    user, item, form, route, content_length
):
    grant(user, {"http.POST": [EXAMPLE]}, "")
    body, content_type = FORMS[form]
    length = len(body) if content_length == "length" else content_length

    response = asgi_put(
        user, f"/ninja/{route}/", body, length, content_type, method="POST"
    )

    assert response.status_code in (400, 403), response.content
    assert not ExampleAccessControlledModel.objects.filter(rbac_context="B").exists()


REPEATED = b"rbac_context=&rbac_context=B&name=x"


@pytest.mark.parametrize("route", ["form", "form-async"])
@pytest.mark.parametrize("method", ["PUT", "POST"])
@pytest.mark.parametrize(
    "content_length", [None, 0, "length"], ids=["missing", "zero", "length"]
)
def test_a_repeated_single_valued_form_field_is_refused(
    user, item, route, method, content_length
):
    # Whatever the Content-Length, the form ninja reads is the one refused:
    # a field one value is read of, given twice, is a 400 (#56).
    grant(user, {"http.POST": [EXAMPLE]}, "")
    length = len(REPEATED) if content_length == "length" else content_length
    path = f"/ninja/{route}/{item.pk}/" if method == "PUT" else f"/ninja/{route}/"

    response = asgi_put(
        user,
        path,
        REPEATED,
        length,
        "application/x-www-form-urlencoded",
        method=method,
    )

    assert response.status_code == 400, response.content
    assert json.loads(response.content)["errors"].keys() == {"rbac_context"}
    assert not ExampleAccessControlledModel.objects.filter(rbac_context="B").exists()


@pytest.mark.parametrize("route", ["contexts-form", "contexts-form-async"])
@pytest.mark.parametrize(
    "body, grants, status",
    [
        # The object lands in its default rbac_context "", checked after the
        # save (save_checked): any one context the form names passes before.
        (b"name=x&rbac_contexts=A&rbac_contexts=B", ["A"], 403),
        (b"name=x&rbac_contexts=A", ["A"], 403),
        (b"name=x&rbac_contexts=A", ["", "A"], 201),
    ],
)
@pytest.mark.parametrize(
    "content_length", [None, 0, "length"], ids=["missing", "zero", "length"]
)
def test_contexts_a_form_names_are_checked_where_the_object_lands(
    user, route, body, grants, status, content_length
):
    for context in grants:
        grant(user, {"http.POST": [EXAMPLE]}, context)
    length = len(body) if content_length == "length" else content_length

    response = asgi_put(
        user,
        f"/ninja/{route}/",
        body,
        length,
        "application/x-www-form-urlencoded",
        method="POST",
    )

    assert response.status_code == status, response.content


# Reading a query parameter reads no form (#56's refusal looks only at a form
# already read), under ASGI as under WSGI.


def test_a_query_parameter_before_a_body_parameter_reads_no_form(
    user, multipart_parses
):
    body = encode_multipart(BOUNDARY, {"payload": json.dumps({"name": "x"})})

    response = asgi_put(
        user, "/ninja/query-body/", body, len(body), MULTIPART_CONTENT, "POST", b"q=1"
    )

    assert response.status_code == 415, response.content
    assert multipart_parses == []


@pytest.mark.parametrize(
    "body",
    [
        pytest.param(b"--not-a-multipart-body", id="malformed"),
        pytest.param(
            encode_multipart(BOUNDARY, {"file": io.BytesIO(b"x" * 4_000_000)}),
            id="with-a-large-file",
        ),
    ],
)
def test_a_query_only_write_reads_no_form(user, body, multipart_parses):
    response = asgi_put(
        user, "/ninja/query-only/", body, len(body), MULTIPART_CONTENT, "POST", b"q=1"
    )

    assert response.status_code == 200, response.content
    assert json.loads(response.content) == {"q": "1"}
    assert multipart_parses == []


@pytest.mark.parametrize("route", ["form", "form-async"])
def test_a_repeated_field_of_a_multipart_form_is_refused(user, route):
    grant(user, {"http.POST": [EXAMPLE]}, "")
    body = encode_multipart(BOUNDARY, {"rbac_context": ["", "B"], "name": "x"})

    response = asgi_put(
        user, f"/ninja/{route}/", body, len(body), MULTIPART_CONTENT, "POST"
    )

    assert response.status_code == 400, response.content
    assert json.loads(response.content)["errors"].keys() == {"rbac_context"}
    assert not ExampleAccessControlledModel.objects.exists()
