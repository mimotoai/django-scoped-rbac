"""The ninja building blocks (scoped_rbac.ninja) over the access core, through a
small test API over ExampleAccessControlledModel mounted at ``/blocks/``."""

import json
from types import SimpleNamespace

import pytest
from django.contrib.auth.models import AnonymousUser
from django.http import Http404
from django.test import Client, RequestFactory
from django.urls import path
from ninja import Field, NinjaAPI, Query, Schema, Status
from ninja.decorators import decorate_view
from ninja.errors import AuthenticationError, HttpError
from ninja.errors import ValidationError as NinjaValidationError
from ninja.security import django_auth
from scrudful.entity import Entity
from scrudful.ninja import (
    ScrudfulRouter,
    described,
    scrudful,
    scrudful_create,
    scrudful_list,
)

from scoped_rbac import access, conf, problems
from scoped_rbac.ninja import (
    authorize_write,
    authorized_list,
    checked_list,
    install_error_handlers,
    list_check,
    rbac_load,
    request_content,
    request_json,
    resolve_user,
    save_checked,
    validation_error,
)
from scoped_rbac.policy import Permission
from scoped_rbac.rbac_contexts import SOME_CONTEXT

from .helpers import EXAMPLE, grant
from .models import ExampleAccessControlledModel
from .semantic.exchanges import HSR_LINK, masked_hsr

pytestmark = [pytest.mark.urls(__name__), pytest.mark.django_db]

EXAMPLE_LIST = f"{EXAMPLE}/list"
#: An authenticated request user for the error handlers (no database needed).
AUTHENTICATED = SimpleNamespace(is_authenticated=True, is_active=True)
ERROR = problems.problem_entity()
PROBLEM_LINKS = problems.PROBLEM_LINKS


class ExampleIn(Schema):
    name: str = Field(max_length=128)
    rbac_context: str = ""


class ExamplePatch(Schema):
    name: str | None = None
    rbac_context: str | None = None


class ExampleOut(Schema):
    id: int
    name: str
    rbac_context: str


class Inner(Schema):
    count: int = Field(ge=1)


class Nested(Schema):
    title: str
    inner: Inner


def href(request, obj):
    return request.build_absolute_uri(f"/blocks/examples/{obj.pk}")


def examples():
    return ExampleAccessControlledModel.objects.order_by("pk")


load_example = rbac_load(ExampleAccessControlledModel, EXAMPLE)
router = ScrudfulRouter()


@router.api_operation(["GET", "HEAD"], "/examples", response=list[ExampleOut])
@scrudful_list(
    href_func=href, error=ERROR, error_body_func=problems.conditional_problem
)
def list_examples(request):
    return authorized_list(request, examples(), EXAMPLE)


@router.api_operation(["GET", "HEAD"], "/checked/examples", response=list[ExampleOut])
@scrudful_list(
    href_func=href,
    error=ERROR,
    error_body_func=problems.conditional_problem,
    **list_check(EXAMPLE, lambda request: examples()),
)
def list_examples_checked_first(request):
    return checked_list(request)


@router.post("/examples", response={201: ExampleOut})
@scrudful_create(location_func=href)
def create_example(request, payload: ExampleIn):
    data = payload.model_dump()
    authorize_write(request, EXAMPLE, [payload.rbac_context], request_content(request))
    return save_checked(
        request,
        EXAMPLE,
        instance=None,
        model=ExampleAccessControlledModel,
        save=lambda: ExampleAccessControlledModel.objects.create(**data),
    )


@router.api_operation(["GET", "HEAD"], "/examples/{int:pk}", response=ExampleOut)
@scrudful(load=load_example, error=ERROR)
def get_example(request, pk: int, obj):
    return obj


def _updater(obj, values):
    def save():
        for name, value in values.items():
            setattr(obj, name, value)
        obj.save()
        return obj

    return save


@router.put("/examples/{int:pk}", response=ExampleOut)
@scrudful(load=load_example, error=ERROR)
def put_example(request, pk: int, payload: ExampleIn, obj):
    return save_checked(
        request, EXAMPLE, instance=obj, save=_updater(obj, payload.model_dump())
    )


@router.patch("/examples/{int:pk}", response=ExampleOut)
@scrudful(load=load_example, error=ERROR)
def patch_example(request, pk: int, payload: ExamplePatch, obj):
    values = payload.model_dump(exclude_unset=True)
    return save_checked(request, EXAMPLE, instance=obj, save=_updater(obj, values))


@router.delete("/examples/{int:pk}", response={204: None})
@scrudful(load=load_example, error=ERROR)
def delete_example(request, pk: int, obj):
    obj.delete()
    return Status(204, None)


@router.post("/validate", response=dict)
@described(Entity())
def validate(request, payload: Nested, page: int = Query(1, ge=1)):
    return {"ok": True}


def header_user(request):
    from django.contrib.auth import get_user_model

    name = request.headers.get("X-User")
    return get_user_model().objects.filter(username=name).first() if name else None


@router.api_operation(
    ["GET", "HEAD"], "/authed/examples", response=list[ExampleOut], auth=header_user
)
@scrudful_list(href_func=href, error=ERROR)
def list_examples_authed(request):
    return authorized_list(request, examples(), EXAMPLE)


@router.api_operation(
    ["GET", "HEAD"],
    "/session-authed/examples",
    response=list[ExampleOut],
    auth=django_auth,
)
@scrudful_list(href_func=href, error=ERROR)
def list_examples_session_authed(request):
    return authorized_list(request, examples(), EXAMPLE)


api = NinjaAPI(urls_namespace="test-ninja-blocks", default_router=ScrudfulRouter())
api.add_router("/", router)
install_error_handlers(api)


def bare_router():
    """A router with one list_check list, for an API without
    install_error_handlers."""
    own = ScrudfulRouter()

    @own.api_operation(["GET", "HEAD"], "/examples", response=list[ExampleOut])
    @scrudful_list(href_func=href, error=ERROR, **list_check(EXAMPLE, examples()))
    def own_list(request):
        return checked_list(request)

    return own


bare_api = NinjaAPI(urls_namespace="test-ninja-blocks-bare")
bare_api.add_router("/", bare_router())

urlpatterns = [
    path("blocks/", api.urls),
    path("bare/", bare_api.urls),
]


# Helpers


def client(user=None):
    c = Client()
    if user is not None:
        c.force_login(user)
    return c


def send(c, method, url, body=None, **headers):
    kwargs = {"headers": headers} if headers else {}
    if body is not None:
        kwargs["data"] = body if isinstance(body, str) else json.dumps(body)
        kwargs["content_type"] = "application/json"
    return getattr(c, method)(url, **kwargs)


def item_url(obj_or_pk):
    return f"/blocks/examples/{getattr(obj_or_pk, 'pk', obj_or_pk)}"


def make(name="x", context="A"):
    return ExampleAccessControlledModel.objects.create(name=name, rbac_context=context)


def assert_problem(response, status, code, detail=None, *, described=True):
    """`response` is the problem; a response of a described path (scrudful
    0.10) also carries its HSR link, after the other Links; one an error
    handler gives outside any route (``described=False``) none."""
    assert response.status_code == status, response.content
    assert response["Content-Type"] == problems.PROBLEM_JSON
    links = f"{PROBLEM_LINKS}, {HSR_LINK}" if described else PROBLEM_LINKS
    assert masked_hsr(response["Link"]) == links
    body = json.loads(response.content)
    assert body["code"] == code, body
    assert body["status"] == status
    if detail is not None:
        assert body["detail"] == detail
    return body


# Tests


def test_rbac_load_hidden_404_visible_403_allowed_returns_obj(user):
    grant(user, {"http.GET": [EXAMPLE], "http.PATCH": [EXAMPLE]}, "A")
    grant(user, {"http.GET": [EXAMPLE]}, "B")
    allowed, visible, hidden = make("a", "A"), make("b", "B"), make("c", "C")
    c = client(user)

    response = send(c, "patch", item_url(allowed), {"name": "a2"})
    assert response.status_code == 200, response.content
    assert response.json() == {"id": allowed.pk, "name": "a2", "rbac_context": "A"}

    assert_problem(
        send(c, "patch", item_url(visible), {"name": "b2"}),
        403,
        "permission_denied",
        access.AccessDenied.default_message,
    )
    assert_problem(
        send(c, "patch", item_url(hidden), {"name": "c2"}),
        404,
        "not_found",
        "Not found.",
    )
    assert_problem(send(c, "get", item_url(hidden)), 404, "not_found", "Not found.")
    assert send(c, "get", item_url(visible)).status_code == 200
    visible.refresh_from_db()
    hidden.refresh_from_db()
    assert (visible.name, hidden.name) == ("b", "c")


def test_rbac_load_missing_404(user):
    grant(user, {"http.GET": [EXAMPLE], "http.PATCH": [EXAMPLE]}, "A")
    hidden = make("c", "C")
    c = client(user)

    for method, body in (("get", None), ("patch", {"name": "y"})):
        missing = send(c, method, item_url(hidden.pk + 100), body)
        hidden_response = send(c, method, item_url(hidden), body)
        assert_problem(missing, 404, "not_found", "Not found.")
        assert missing.content == hidden_response.content
        assert dict(missing.headers) == dict(hidden_response.headers)


def test_no_grant_anywhere_is_403_before_lookup(user):
    """Without PATCH anywhere, a hidden object and a missing one are both 403:
    the request-level check comes before the lookup."""
    grant(user, {"http.GET": [EXAMPLE]}, "A")
    hidden = make("c", "C")
    c = client(user)

    existing = send(c, "patch", item_url(hidden), {"name": "y"})
    missing = send(c, "patch", item_url(hidden.pk + 100), {"name": "y"})

    assert_problem(existing, 403, "permission_denied")
    assert existing.content == missing.content


def test_conditional_only_grantee_detail_is_403_list_is_filtered(user):
    condition = {"condition": "name == 'yes'"}
    grant(user, {"http.GET": {EXAMPLE: condition, EXAMPLE_LIST: condition}}, "A")
    yes, no = make("yes", "A"), make("no", "A")
    c = client(user)

    assert_problem(send(c, "get", item_url(yes)), 403, "permission_denied")
    assert_problem(send(c, "get", item_url(no)), 403, "permission_denied")
    listed = send(c, "get", "/blocks/examples")
    assert listed.status_code == 200, listed.content
    assert [e["content"]["name"] for e in listed.json()["content"]] == ["yes"]
    assert listed.json()["count"] == 1


def test_saved_check_defaults_framework_free(user):
    """SaveCheck with its default hooks and no web framework: a reserved context
    rolls back; a changed primary key is rejected; `recheck` gets the new
    rbac_context, or None when it did not change."""
    request = SimpleNamespace(user=user, method="PATCH")
    rechecks = []
    check = access.SaveCheck(
        request,
        written_contexts=lambda obj: [obj.rbac_context],
        recheck=lambda obj, ctx: rechecks.append((obj.name, ctx)),
        queryset=ExampleAccessControlledModel.objects.all(),
    )

    with pytest.raises(access.ReservedContext):
        check.create(lambda: make("reserved", "__x"), db="default")
    assert not ExampleAccessControlledModel.objects.exists()

    obj = make("x", "A")
    check.update(obj, _updater(obj, {"name": "same"}), db="default")
    check.update(
        obj, _updater(obj, {"name": "moved", "rbac_context": "B"}), db="default"
    )
    assert rechecks == [("same", None), ("moved", "B")]

    with pytest.raises(access.ReservedContext):
        check.update(obj, _updater(obj, {"rbac_context": "__y"}), db="default")
    obj.refresh_from_db()
    assert obj.rbac_context == "B"

    def change_pk():
        return make("other", "A")

    with pytest.raises(access.PrimaryKeyChanged):
        check.update(obj, change_pk, db="default")
    assert not ExampleAccessControlledModel.objects.filter(name="other").exists()


def test_authorized_list_filters_per_permission(user):
    grant(user, {"http.GET": [EXAMPLE_LIST]}, "A")
    in_a = make("a", "A")
    make("b", "B")
    c = client(user)

    for method in ("get", "head"):
        response = send(c, method, "/blocks/examples")
        assert response.status_code == 200, response.content
    body = send(c, "get", "/blocks/examples").json()
    assert body["count"] == 1
    assert [e["href"] for e in body["content"]] == [
        f"http://testserver/blocks/examples/{in_a.pk}"
    ]


def test_authorized_list_denied_without_list_grant(user):
    grant(user, {"http.GET": [EXAMPLE]}, "A")
    make("a", "A")
    for method in ("get", "head"):
        response = send(client(user), method, "/blocks/examples")
        assert response.status_code == 403
    assert_problem(
        send(client(user), "get", "/blocks/examples"), 403, "permission_denied"
    )


def test_authorize_write_uses_body_contexts(user):
    grant(user, {"http.POST": [EXAMPLE]}, "A")
    c = client(user)

    created = send(c, "post", "/blocks/examples", {"name": "x", "rbac_context": "A"})
    assert created.status_code == 201, created.content
    obj = ExampleAccessControlledModel.objects.get()
    assert created["Location"] == f"http://testserver/blocks/examples/{obj.pk}"

    denied = send(c, "post", "/blocks/examples", {"name": "y", "rbac_context": "B"})
    assert_problem(denied, 403, "permission_denied")
    assert ExampleAccessControlledModel.objects.count() == 1


def test_rbac_load_put_gates_with_body_contexts(user):
    """PUT gates with the body's contexts before the lookup, as DRF's
    IsAuthorized.has_permission does: a hidden object is then 403, not 404."""
    grant(user, {"http.PUT": [EXAMPLE], "http.GET": [EXAMPLE]}, "B")
    hidden = make("c", "C")
    in_b = make("b", "B")
    c = client(user)

    denied = send(c, "put", item_url(hidden), {"name": "y", "rbac_context": "C"})
    assert_problem(denied, 403, "permission_denied")
    allowed = send(c, "put", item_url(in_b), {"name": "b2", "rbac_context": "B"})
    assert allowed.status_code == 200, allowed.content
    hidden_into_b = send(c, "put", item_url(hidden), {"name": "y", "rbac_context": "B"})
    assert_problem(hidden_into_b, 404, "not_found")


def test_save_checked_rolls_back_on_forbidden_destination(user):
    grant(user, {"http.GET": [EXAMPLE], "http.PATCH": [EXAMPLE]}, "A")
    obj = make("x", "A")

    response = send(client(user), "patch", item_url(obj), {"rbac_context": "B"})

    assert_problem(response, 403, "permission_denied")
    obj.refresh_from_db()
    assert obj.rbac_context == "A"


def test_save_checked_rejects_reserved_context(user):
    grant(user, {"http.POST": [EXAMPLE]}, "*")

    response = send(
        client(user), "post", "/blocks/examples", {"name": "x", "rbac_context": "__x"}
    )

    assert_problem(response, 400, "reserved_rbac_context")
    assert not ExampleAccessControlledModel.objects.exists()


def test_resolve_user_from_auth(user):
    request = SimpleNamespace(auth=user, user=AnonymousUser())
    resolve_user(request)
    assert request.user == user

    # A non-user auth result leaves Django's user alone.
    request = SimpleNamespace(auth="token", user=AnonymousUser())
    resolve_user(request)
    assert request.user.is_anonymous
    request = SimpleNamespace(user=user)
    resolve_user(request)
    assert request.user == user

    # The blocks resolve it first: the list is the auth user's, not the session's.
    grant(user, {"http.GET": [EXAMPLE_LIST]}, "A")
    make("a", "A")
    response = client().get(
        "/blocks/authed/examples", headers={"X-User": user.username}
    )
    assert response.status_code == 200, response.content
    assert response.json()["count"] == 1


def hook_user(request):
    return request.hooked_user


@pytest.mark.parametrize("by_path", [True, False])
def test_resolve_user_hook(monkeypatch, user, by_path):
    hook = "tests.test_ninja_blocks.hook_user" if by_path else hook_user
    monkeypatch.setattr(
        conf, "RESOLVED_SETTINGS", conf.Settings([{"NINJA_USER": hook}])
    )
    request = SimpleNamespace(auth="token", user=AnonymousUser(), hooked_user=user)

    resolve_user(request)

    assert request.user == user
    # A hook finding nobody gives the anonymous user.
    request = SimpleNamespace(auth=user, user=user, hooked_user=None)
    resolve_user(request)
    assert request.user.is_anonymous


def test_error_handlers_validation_400_with_dotted_fields(user):
    c = client(user)

    response = send(
        c, "post", "/blocks/validate?page=0", {"title": None, "inner": {"count": 0}}
    )

    body = assert_problem(response, 400, "invalid", "Invalid input.")
    assert body["errors"] == {
        "page": [{"code": "min_value", "message": "This value is too small."}],
        "title": [{"code": "null", "message": "This field may not be null."}],
        "inner.count": [{"code": "min_value", "message": "This value is too small."}],
    }

    response = send(c, "post", "/blocks/validate?page=x", {"inner": {"count": "abc"}})
    body = assert_problem(response, 400, "invalid")
    assert body["errors"] == {
        "page": [{"code": "invalid", "message": "This value is not valid."}],
        "title": [{"code": "required", "message": "This field is required."}],
        "inner.count": [{"code": "invalid", "message": "This value is not valid."}],
    }

    # A value of the wrong type is invalid; only a null is "null" (ninja drops the
    # pydantic input that tells them apart).
    response = send(c, "post", "/blocks/validate", {"title": 5, "inner": {"count": 1}})
    body = assert_problem(response, 400, "invalid")
    assert body["errors"] == {
        "title": [{"code": "invalid", "message": "This value is not valid."}]
    }


def test_error_handlers_list_page_parameters_and_invalid_page(user):
    grant(user, {"http.GET": [EXAMPLE_LIST]}, "A")
    c = client(user)

    body = assert_problem(
        send(c, "get", "/blocks/examples?page=0&page_size=1001"), 400, "invalid"
    )
    assert body["errors"] == {
        "page": [{"code": "min_value", "message": "This value is too small."}],
        "page_size": [{"code": "max_value", "message": "This value is too large."}],
    }
    assert_problem(
        send(c, "get", "/blocks/examples?page=9"), 404, "not_found", "Invalid page."
    )


def test_error_handlers_parse_error(user):
    grant(user, {"http.POST": [EXAMPLE]}, "A")

    response = send(client(user), "post", "/blocks/examples", "{not json")

    body = assert_problem(response, 400, "parse_error")
    assert body == problems.problem(400, code="parse_error")


@pytest.mark.parametrize(
    "exc, status, code, detail",
    [
        (AuthenticationError(), 401, "not_authenticated", "Unauthorized"),
        (
            HttpError(405, "Method not allowed"),
            405,
            "method_not_allowed",
            "Method Not Allowed",
        ),
        (HttpError(404, "Invalid page."), 404, "not_found", "Invalid page."),
        (
            HttpError(403, "CSRF check Failed"),
            403,
            "permission_denied",
            "CSRF check Failed",
        ),
        (HttpError(409, "Conflict here"), 409, "error", "Conflict here"),
        (Http404("whatever"), 404, "not_found", "Not found."),
        (
            access.AccessDenied(),
            403,
            "permission_denied",
            access.AccessDenied.default_message,
        ),
        (access.ObjectNotFound(), 404, "not_found", "Not found."),
        (access.ReservedContext(), 400, "reserved_rbac_context", None),
        (access.PrimaryKeyChanged(), 400, "primary_key_changed", None),
    ],
)
def test_error_handlers_map_errors_to_problems(exc, status, code, detail):
    request = RequestFactory().get("/blocks/x")
    request.user = AUTHENTICATED  # without a user, a denial is the anonymous 401

    response = api.on_exception(request, exc)

    body = assert_problem(response, status, code, detail, described=False)
    assert set(body) == {"type", "title", "status", "detail", "code"}


def test_error_handlers_match_drf_wording():
    """The shared helper gives both front ends the same problems."""
    from rest_framework import exceptions

    from scoped_rbac import rest

    drf = {
        401: exceptions.NotAuthenticated(),
        405: exceptions.MethodNotAllowed("PATCH"),
        404: exceptions.NotFound("Invalid page."),
    }
    ninja = {
        401: AuthenticationError(),
        405: HttpError(405, "Method not allowed"),
        404: HttpError(404, "Invalid page."),
    }
    for status, exc in drf.items():
        drf_response = rest.exception_handler(exc, {})
        ninja_response = api.on_exception(RequestFactory().get("/"), ninja[status])
        assert ninja_response.status_code == drf_response.status_code == status
        assert json.loads(ninja_response.content) == drf_response.data


def test_error_handlers_opt_out_native(monkeypatch):
    monkeypatch.setattr(
        conf, "RESOLVED_SETTINGS", conf.Settings([{"UNIFORM_ERRORS": {"ninja": False}}])
    )
    native = NinjaAPI(urls_namespace="test-ninja-blocks-native")
    install_error_handlers(native)
    request = RequestFactory().get("/")
    request.user = AUTHENTICATED  # without a user, a denial is the anonymous 401

    for exc, status in (
        (access.AccessDenied(), 403),
        (access.ObjectNotFound(), 404),
        (access.ReservedContext(), 400),
    ):
        response = native.on_exception(request, exc)
        assert response.status_code == status
        assert response["Content-Type"].startswith("application/json")
        assert json.loads(response.content) == {"detail": exc.message}
        assert "Link" not in response

    # ninja's own handlers stay: a validation error is its native 422.
    response = native.on_exception(request, NinjaValidationError([{"loc": ["query"]}]))
    assert response.status_code == 422


def test_access_error_problem_links_appear_once(user):
    """An AccessError raised in a scrudful operation (whose error entity adds the
    problem Links too) has them once, as one raised outside does."""
    grant(user, {"http.GET": [EXAMPLE], "http.PATCH": [EXAMPLE]}, "A")
    response = send(client(user), "patch", item_url(make("b", "B")), {"name": "y"})
    assert_problem(response, 404, "not_found")


def test_scope_by_context_for_detail_get(user):
    """A GET lookup is scoped by context like DRF's: an object stored in a
    reserved context is not found, though every grant is also in SOME_CONTEXT."""
    grant(user, {"http.GET": [EXAMPLE]}, "A")
    stored = make("s", SOME_CONTEXT)

    assert_problem(send(client(user), "get", item_url(stored)), 404, "not_found")
    assert access.may_act_in(
        SimpleNamespace(user=user), Permission("http.GET", EXAMPLE), SOME_CONTEXT
    )


def test_resolve_user_calls_the_hook_once_per_request(monkeypatch, user):
    """The resolved user is kept, so every check of a request (the post-save
    re-check included) uses the same user and cached policy."""
    calls = []

    def counting_hook(request):
        calls.append(request)
        return type(user).objects.get(pk=user.pk)  # a new instance every call

    monkeypatch.setattr(
        conf, "RESOLVED_SETTINGS", conf.Settings([{"NINJA_USER": counting_hook}])
    )
    request = SimpleNamespace(user=AnonymousUser())

    resolve_user(request)
    first = request.user
    resolve_user(request)

    assert request.user is first
    assert len(calls) == 1


def test_validation_errors_raised_by_other_code():
    """A ValidationError not built from ninja's parameter models: its loc's source
    (and a body's payload name) is dropped."""
    exc = NinjaValidationError(
        [
            {"loc": ("body", "payload", "name"), "type": "missing"},
            {"loc": ("query", "page"), "type": "int_parsing"},
            {"cursor": "Invalid Cursor"},
        ]
    )

    response = api.on_exception(RequestFactory().get("/"), exc)

    body = assert_problem(response, 400, "invalid", described=False)
    assert body["errors"] == {
        "name": [{"code": "required", "message": "This field is required."}],
        "page": [{"code": "invalid", "message": "This value is not valid."}],
        "": [{"code": "invalid", "message": "This value is not valid."}],
    }


def test_install_error_handlers_twice_keeps_one_wrapper():
    again = NinjaAPI(urls_namespace="test-ninja-blocks-twice")
    install_error_handlers(again)
    wrapped = again.validation_error_from_error_contexts
    install_error_handlers(again)
    assert again.validation_error_from_error_contexts is wrapped


def test_rbac_load_malformed_lookup_is_not_found(user):
    grant(user, {"http.GET": [EXAMPLE]}, "A")
    load = rbac_load(ExampleAccessControlledModel, EXAMPLE)
    request = RequestFactory().get("/")
    request.user = user
    with pytest.raises(access.ObjectNotFound):
        load(request, pk="not-a-number")


def test_rbac_load_after_a_checked_write_finds_nothing_softly(user):
    # scrudful calls load again after a 2xx PUT / PATCH: once save_checked has
    # passed, an object the write moved out of the queryset is None (no
    # validators, as DRF), not a 404 for a committed write.
    grant(user, {"http.PATCH": [EXAMPLE]}, "A")
    obj = make("kept", "A")
    load = rbac_load(
        ExampleAccessControlledModel,
        EXAMPLE,
        queryset=ExampleAccessControlledModel.objects.exclude(name="gone"),
    )
    request = RequestFactory().patch("/")
    request._dont_enforce_csrf_checks = True  # as Django's test client
    request.user = user
    assert load(request, pk=obj.pk) == obj

    save_checked(request, EXAMPLE, instance=obj, save=_updater(obj, {"name": "gone"}))

    assert load(request, pk=obj.pk) is None
    fresh = RequestFactory().patch("/")
    fresh._dont_enforce_csrf_checks = True
    fresh.user = user
    with pytest.raises(access.ObjectNotFound):
        load(fresh, pk=obj.pk)


def test_save_checked_create_needs_a_model(user):
    request = RequestFactory().post("/")
    request._dont_enforce_csrf_checks = True  # as Django's test client
    request.user = user
    with pytest.raises(TypeError):
        save_checked(request, EXAMPLE, instance=None, save=lambda: None)


def test_request_content_of_a_form_body():
    # Read as a form first, the body is gone (RawPostDataException): the form's
    # fields stand in for it, rather than a 500.
    request = RequestFactory().post("/", {"rbac_context": "A"})
    assert request.POST["rbac_context"] == "A"

    assert request_content(request) == {"rbac_context": "A"}


@pytest.mark.parametrize(
    "exc, status",
    [
        (access.AccessDenied(), 401),
        (access.ObjectNotFound(), 404),
        (access.ReservedContext(), 400),
    ],
)
def test_denials_of_the_anonymous_user_are_401(exc, status):
    # As DRF's NotAuthenticated: a denied anonymous user is asked to
    # authenticate; a missing (or hidden) object stays a 404.
    request = RequestFactory().get("/blocks/x")
    request.user = AnonymousUser()

    response = api.on_exception(request, exc)

    assert response.status_code == status
    if status == 401:
        assert_problem(
            response, 401, "not_authenticated", "Unauthorized", described=False
        )


def test_json_is_sent_without_charset():
    response = api.create_response(RequestFactory().get("/"), {"a": 1}, status=200)

    assert response["Content-Type"] == "application/json"


@pytest.mark.parametrize(
    "sent, kept",
    [
        # What scrudful 0.7 adds (OPTIONS, its 400 / 412 / 428, the error entity).
        ("application/json; charset=utf-8", "application/json"),
        ("application/problem+json; charset=UTF-8", "application/problem+json"),
        # Bytes in another charset, other parameters, other content: as sent.
        ("application/json; charset=latin-1", "application/json; charset=latin-1"),
        (
            "application/json; charset=utf-8; profile=x",
            "application/json; charset=utf-8; profile=x",
        ),
        ("text/plain; charset=utf-8", "text/plain; charset=utf-8"),
    ],
)
def test_scrudfuls_json_charset_is_dropped(sent, kept):
    from django.http import HttpResponse

    from scoped_rbac.ninja.blocks import _without_charset

    response = _without_charset(api, HttpResponse(b"{}", content_type=sent))

    assert response["Content-Type"] == kept


def test_json_is_written_as_drf_writes_it():
    # DRF's JSONRenderer defaults: compact, UTF-8 rather than \u escapes, U+2028
    # and U+2029 escaped, NaN rejected (Task 8 parity: the same bytes).
    request = RequestFactory().get("/")
    data = {"a": [1, "na\u00efve \u2603 \u2028 \u2029"]}

    response = api.create_response(request, data, status=200)

    assert response.content.decode() == '{"a":[1,"na\u00efve \u2603 \\u2028 \\u2029"]}'
    with pytest.raises(ValueError):
        api.create_response(request, {"a": float("nan")}, status=200)


def test_a_configured_renderer_is_kept():
    from ninja.renderers import JSONRenderer

    class Indented(JSONRenderer):
        json_dumps_params = {"indent": 2}

    configured = NinjaAPI(urls_namespace="configured", renderer=Indented())
    install_error_handlers(configured)

    assert type(configured.renderer) is Indented


def test_access_error_problems_expose_the_link():
    # As scrudful's error handlers expose it (and DRF's problems do).
    request = RequestFactory().get("/blocks/x")
    request.user = AnonymousUser()

    for exc in (access.ObjectNotFound(), access.AccessDenied()):
        response = api.on_exception(request, exc)

        assert response["Access-Control-Expose-Headers"] == "Link"


def test_resolve_user_checks_csrf_only_for_the_session_user(user, monkeypatch):
    # The session's authenticated user, an unsafe method, no token: denied.
    request = RequestFactory().post("/")
    request.user = user
    with pytest.raises(access.AccessDenied, match="^CSRF Failed: "):
        resolve_user(request)

    # A safe method needs no token.
    safe = RequestFactory().get("/")
    safe.user = user
    resolve_user(safe)

    # A user from the NINJA_USER hook (or request.auth) is not the session's.
    monkeypatch.setattr(
        conf, "RESOLVED_SETTINGS", conf.Settings([{"NINJA_USER": lambda r: user}])
    )
    hooked = RequestFactory().post("/")
    hooked.user = AnonymousUser()
    resolve_user(hooked)
    assert hooked.user == user


def test_a_request_without_a_user_is_the_anonymous_user():
    # An API mounted without Django's authentication middleware, no auth and no
    # NINJA_USER hook: the request has no `user` at all. It is the anonymous
    # user's request (the test settings let it read objects in ""), and a
    # denial is the anonymous user's 401, not a 500.
    from django.urls import resolve

    readable = make("anyone", "")
    for path_, status in ((item_url(readable), 200), ("/blocks/examples", 401)):
        request = RequestFactory().get(path_)
        assert not hasattr(request, "user")

        match = resolve(path_)
        response = match.func(request, *match.args, **match.kwargs)

        assert response.status_code == status, response.content
    assert_problem(response, 401, "not_authenticated", "Unauthorized")


@pytest.mark.parametrize("uniform", [True, False])
def test_an_error_handler_denial_without_a_user_is_401(monkeypatch, uniform):
    # A request without a user, even one resolve_user never saw (an
    # AccessDenied raised before it), is the anonymous user's: 401.
    handled = api
    if not uniform:
        monkeypatch.setattr(
            conf,
            "RESOLVED_SETTINGS",
            conf.Settings([{"UNIFORM_ERRORS": {"ninja": False}}]),
        )
        handled = NinjaAPI(urls_namespace="test-ninja-blocks-no-user-native")
        install_error_handlers(handled)
    request = RequestFactory().get("/blocks/x")
    assert not hasattr(request, "user")

    response = handled.on_exception(request, access.AccessDenied())

    assert response.status_code == 401, response.content
    if uniform:
        assert_problem(
            response, 401, "not_authenticated", "Unauthorized", described=False
        )
    else:
        assert json.loads(response.content) == {"detail": "Unauthorized"}


def test_list_check_decides_before_the_parameters(user, monkeypatch):
    # Without it, ninja answers a bad page before the list's request-level
    # check; with it, in DRF's order: 401 / 403, the conditional-list limit,
    # then the page parameters.
    anonymous = client().get("/blocks/checked/examples?page=x")
    assert_problem(anonymous, 401, "not_authenticated")
    assert client().get("/blocks/examples?page=x").status_code == 400
    forbidden = client(user).get("/blocks/checked/examples?page_size=0")
    assert_problem(forbidden, 403, "permission_denied")

    sources = conf.scoped_rbac_settings().sources
    monkeypatch.setattr(
        conf,
        "RESOLVED_SETTINGS",
        conf.Settings([*sources, {"CONDITIONAL_LIST_MAX_ROWS": 1}]),
    )
    grant(user, {"http.GET": {EXAMPLE_LIST: {"condition": "name != ''"}}}, "A")
    make("a")
    make("b")
    too_large = client(user).get("/blocks/checked/examples?page=x")
    assert_problem(too_large, 400, "conditional_list_too_large")

    make("c", "Z")  # not a candidate
    monkeypatch.setattr(
        conf,
        "RESOLVED_SETTINGS",
        conf.Settings([*sources, {"CONDITIONAL_LIST_MAX_ROWS": 2}]),
    )
    bad_page = client(user).get("/blocks/checked/examples?page=x&page_size=0")
    body = assert_problem(bad_page, 400, "invalid")
    assert set(body["errors"]) == {"page", "page_size"}


def test_list_check_filters_once(user, monkeypatch):
    # The handler lists what list_check authorized: one check and one
    # per-object scan a request.
    grant(user, {"http.GET": {EXAMPLE_LIST: {"condition": "name != 'b'"}}}, "A")
    make("a")
    make("b")
    calls = []
    filter_authorized = access.filter_authorized

    def counting(*args, **kwargs):
        calls.append(args)
        return filter_authorized(*args, **kwargs)

    monkeypatch.setattr(access, "filter_authorized", counting)

    response = client(user).get("/blocks/checked/examples")

    assert response.status_code == 200, response.content
    names = [entry["content"]["name"] for entry in response.json()["content"]]
    assert names == ["a"]
    assert len(calls) == 1


def test_checked_list_without_list_check_fails_closed():
    with pytest.raises(RuntimeError, match="list_check"):
        checked_list(RequestFactory().get("/"))


def test_list_check_gives_scrudful_lists_two_hooks():
    hooks = list_check(EXAMPLE, examples())

    assert set(hooks) == {"before", "after_throttles"}


def test_list_check_before_alone_lists_nothing(user):
    # The rows come from after_throttles: an operation given only before (the
    # request-level check) fails closed.
    grant(user, {"http.GET": [EXAMPLE_LIST]}, "A")
    make("a")
    request = RequestFactory().get("/")
    request.user = user

    list_check(EXAMPLE, examples())["before"](request)

    with pytest.raises(RuntimeError, match="list_check"):
        checked_list(request)


@pytest.mark.parametrize("granted", [False, True])
def test_list_check_after_throttles_alone_checks_the_request(user, granted):
    # Without before, after_throttles still makes the request-level check.
    if granted:
        grant(user, {"http.GET": [EXAMPLE_LIST]}, "A")
        make("a")
    request = RequestFactory().get("/")
    request.user = user
    after_throttles = list_check(EXAMPLE, examples())["after_throttles"]

    if not granted:
        with pytest.raises(access.AccessDenied):
            after_throttles(request)
        with pytest.raises(RuntimeError):
            checked_list(request)
    else:
        after_throttles(request)
        assert [row.name for row in checked_list(request)] == ["a"]


@pytest.mark.django_db
def test_list_check_refuses_without_install_error_handlers(user):
    # Nothing answers the AccessError: it is raised, never a listing.
    with pytest.raises(access.AccessDenied):
        client().get("/bare/examples?page=x")
    grant(user, {"http.GET": [EXAMPLE_LIST]}, "A")
    make("a")

    response = client(user).get("/bare/examples")

    assert response.status_code == 200, response.content
    assert response.json()["count"] == 1


@pytest.mark.parametrize(
    "body, content_type, expected",
    [
        ('{"name": "é"}'.encode(), "application/json", {"name": "é"}),
        (b'\xef\xbb\xbf{"name": "x"}', "application/json", None),
        ('{"name": "x"}'.encode("utf-16"), "application/json", None),
        (
            '{"name": "x"}'.encode("utf-16"),
            "application/json; charset=utf-16",
            {"name": "x"},
        ),
        ('{"name": "é"}'.encode("latin-1"), "application/json", None),
        (
            '{"name": "é"}'.encode("latin-1"),
            "application/json; charset=latin-1",
            {"name": "é"},
        ),
        (b'{"name": "x"}', "application/json; charset=no-such", {"name": "x"}),
        (b'{"name": "x"}', "application/json; charset=hex", None),
        (b'{"name": NaN}', "application/json", None),
        # UTF-8 declared as latin-1: DRF reads "Ã©", ninja's parser "é".
        ('{"name": "é"}'.encode(), "application/json; charset=latin-1", None),
    ],
)
def test_bodies_are_decoded_as_drf_decodes_them(body, content_type, expected):
    # DRF's JSONParser: the Content-Type's charset (else UTF-8), a text
    # encoding, then JSON text. None: DRF's 400 parse_error, from
    # request_content too (never {} for a body with content: fail closed).
    request = RequestFactory().put("/", body, content_type)
    if expected is None:
        for read in (request_json, request_content):
            with pytest.raises(HttpError) as raised:
                read(RequestFactory().put("/", body, content_type))
            assert raised.value.status_code == 400
    else:
        assert request_json(request) == expected
        assert request_content(RequestFactory().put("/", body, content_type)) == (
            expected
        )


@pytest.mark.parametrize(
    "body, content_type, expected",
    [
        (b"", "application/json", {}),
        (b"[1]", "application/json", {}),
        (b"null", "application/json", {}),
        (b"name=x&rbac_context=B", "application/x-www-form-urlencoded", None),
    ],
)
def test_request_content_is_empty_only_without_fields(body, content_type, expected):
    request = RequestFactory().post("/", body, content_type)
    if expected is None:
        expected = request.POST.dict()
        assert expected == {"name": "x", "rbac_context": "B"}
    assert request_content(request) == expected


def test_request_content_of_a_json_body_of_another_media_type_is_a_415():
    request = RequestFactory().put("/", b'{"rbac_context": "B"}', "text/plain")
    with pytest.raises(HttpError) as raised:
        request_content(request)
    assert raised.value.status_code == 415


@pytest.mark.parametrize("granted, allowed", [([""], False), (["", "B"], True)])
def test_save_checked_checks_a_created_objects_context(user, granted, allowed):
    # Whatever the body named, the created object's rbac_context is checked
    # after the save (as an update's is), and a denial rolls the create back.
    for context in granted:
        grant(user, {"http.POST": [EXAMPLE]}, context)
    request = RequestFactory().post("/")
    request._dont_enforce_csrf_checks = True
    request.user = user

    def save():
        return ExampleAccessControlledModel.objects.create(name="x", rbac_context="B")

    if allowed:
        save_checked(
            request,
            EXAMPLE,
            instance=None,
            model=ExampleAccessControlledModel,
            save=save,
        )
    else:
        with pytest.raises(access.AccessDenied):
            save_checked(
                request,
                EXAMPLE,
                instance=None,
                model=ExampleAccessControlledModel,
                save=save,
            )
    assert ExampleAccessControlledModel.objects.filter(name="x").exists() is allowed


def test_save_checked_create_checks_with_the_policy_from_before_the_save(user):
    # Nothing built the request's policy before save_checked (no
    # authorize_write): the create must not grant its own post-save check.
    from scoped_rbac.models import RoleAssignment

    from .helpers import RA, make_role

    granting = make_role({"http.POST": [RA]})
    request = RequestFactory().post("/")
    request._dont_enforce_csrf_checks = True
    request.user = user

    with pytest.raises(access.AccessDenied):
        save_checked(
            request,
            RA,
            instance=None,
            model=RoleAssignment,
            save=lambda: RoleAssignment.objects.create(
                user=user, role=granting, rbac_context="B"
            ),
        )
    assert not RoleAssignment.objects.filter(user=user).exists()


def test_only_the_saved_objects_load_is_excused_after_save_checked(user):
    # scrudful loads the written object again after the write: that load (the
    # same load, same path parameters) answers None if the object left the
    # user's reach. Any other load in the request is checked as usual.
    grant(user, {"http.PATCH": [EXAMPLE], "http.GET": [EXAMPLE]}, "A")
    mine = make("mine", "A")
    hidden = make("hidden", "Z")
    request = RequestFactory().patch("/")
    request._dont_enforce_csrf_checks = True
    request.user = user
    other_load = rbac_load(ExampleAccessControlledModel, EXAMPLE)

    obj = load_example(request, pk=mine.pk)

    def save():
        obj.rbac_context = "A"
        obj.save()
        return obj

    save_checked(request, EXAMPLE, instance=obj, save=save)
    # The hidden object, through the same load or another one: 404 as usual.
    with pytest.raises(access.ObjectNotFound):
        load_example(request, pk=hidden.pk)
    with pytest.raises(access.ObjectNotFound):
        other_load(request, pk=hidden.pk)
    # The saved object, moved out of reach by someone else: excused (None).
    ExampleAccessControlledModel.objects.filter(pk=mine.pk).update(rbac_context="Z")
    assert load_example(request, pk=mine.pk) is None
    with pytest.raises(access.ObjectNotFound):
        other_load(request, pk=mine.pk)


@pytest.mark.parametrize(
    "body, status, code",
    [
        ({"rbac_context": "B"}, 403, "permission_denied"),
        ({"rbac_context": "__x"}, 400, "reserved_rbac_context"),
        ({"rbac_context": "*"}, 400, "reserved_rbac_context"),
    ],
)
def test_a_save_checked_patch_is_checked_in_its_destination(user, body, status, code):
    grant(user, {"http.PATCH": [EXAMPLE], "http.GET": [EXAMPLE]}, "A")
    target = make("a", "A")

    response = send(
        client(user),
        "patch",
        f"/blocks/examples/{target.pk}",
        body,
        **{"If-Match": "*"},
    )

    assert_problem(response, status, code)
    target.refresh_from_db()
    assert target.rbac_context == "A"


@pytest.mark.parametrize("granted, allowed", [(["A"], False), (["A", "C"], True)])
def test_save_checked_create_needs_its_rbac_context(user, granted, allowed):
    # As an update moving the column: the created object's rbac_context (C)
    # must allow the method, besides any one of its contexts (ctx_a: A).
    from .helpers import BOTH_CONTEXTS
    from .models import ExampleBothContextsModel

    for context in granted:
        grant(user, {"http.POST": [BOTH_CONTEXTS]}, context)
    request = RequestFactory().post("/")
    request._dont_enforce_csrf_checks = True
    request.user = user

    def create():
        return save_checked(
            request,
            BOTH_CONTEXTS,
            instance=None,
            model=ExampleBothContextsModel,
            save=lambda: ExampleBothContextsModel.objects.create(
                rbac_context="C", ctx_a="A"
            ),
        )

    if allowed:
        create()
    else:
        with pytest.raises(access.AccessDenied):
            create()
    assert ExampleBothContextsModel.objects.exists() is allowed


def test_save_checked_accepts_a_save_returning_none(user):
    # save=obj.save returns None: the instance is what was saved.
    grant(user, {"http.PATCH": [EXAMPLE]}, "A")
    obj = make("a", "A")
    request = RequestFactory().patch("/")
    request._dont_enforce_csrf_checks = True
    request.user = user
    obj.name = "b"

    saved = save_checked(request, EXAMPLE, instance=obj, save=obj.save)

    assert saved.name == "b"
    obj.refresh_from_db()
    assert obj.name == "b"


@pytest.mark.parametrize("granted, allowed", [(["A"], False), (["A", "B"], True)])
def test_save_checked_sees_a_move_made_before_it_was_called(user, granted, allowed):
    # The handler moved the column before save_checked: the move is told from
    # the stored row, not from the instance save_checked received, so the new
    # rbac_context B must allow it (its rbac_contexts, ctx_a A, are granted).
    from .helpers import BOTH_CONTEXTS
    from .models import ExampleBothContextsModel

    for context in granted:
        grant(user, {"http.PATCH": [BOTH_CONTEXTS]}, context)
    obj = ExampleBothContextsModel.objects.create(rbac_context="A", ctx_a="A")
    request = RequestFactory().patch("/")
    request._dont_enforce_csrf_checks = True
    request.user = user
    obj.rbac_context = "B"

    def save():
        obj.save()
        return obj

    if allowed:
        save_checked(request, BOTH_CONTEXTS, instance=obj, save=save)
    else:
        with pytest.raises(access.AccessDenied):
            save_checked(request, BOTH_CONTEXTS, instance=obj, save=save)
    obj.refresh_from_db()
    assert obj.rbac_context == ("B" if allowed else "A")


@pytest.mark.parametrize(
    "error, code",
    [
        (
            {"type": "string_type", "loc": ("body", "payload", "name"), "msg": "x"},
            "invalid",
        ),
        (
            {
                "type": "string_type",
                "loc": ("body", "payload", "name"),
                "msg": "x",
                "input": None,
            },
            "null",
        ),
        (
            {
                "type": "int_type",
                "loc": ("body", "payload", "n"),
                "msg": "x",
                "input": "a",
            },
            "invalid",
        ),
    ],
    ids=["no-input", "input-none", "input-str"],
)
def test_a_type_error_is_null_only_for_a_known_none(error, code):
    # ninja's error dicts drop "input": a wrong-type value is "invalid" unless
    # the input is known to be None ("null").
    from scoped_rbac.ninja.blocks import _validation_errors

    errors = _validation_errors(NinjaValidationError([error]))

    assert [c for _, c, _ in errors] == [code]


@pytest.mark.parametrize("value, code", [([1], "invalid"), (None, "null")])
def test_ninjas_own_type_errors_are_null_only_for_null(value, code):
    response = send(
        client(), "post", "/blocks/validate", {"title": "t", "inner": {"count": value}}
    )

    assert_problem(response, 400, "invalid")
    assert response.json()["errors"]["inner.count"][0]["code"] == code


def test_authorize_write_for_a_patch_writing_no_context_is_not_reserved(user):
    # contexts None (the PATCH writes none): the library's own SOME_CONTEXT is
    # no reserved context the body names (it was a 400).
    grant(user, {"http.PATCH": [EXAMPLE]}, "A")
    request = RequestFactory().patch("/")
    request._dont_enforce_csrf_checks = True
    request.user = user

    authorize_write(request, EXAMPLE, None, {"name": "x"})


@pytest.mark.parametrize(
    "resource",
    [
        [{"rbac_context": "__SOME_CONTEXT__"}],
        ExampleIn(name="x", rbac_context="__SOME_CONTEXT__"),
        None,
        {"rbac_context": "__SOME_CONTEXT__"},
        "x",
    ],
    ids=["list", "pydantic", "none", "mapping", "string"],
)
def test_authorize_write_refuses_reserved_contexts_whatever_the_resource(
    user, resource
):
    # The contexts a body writes are refused when reserved, whatever the
    # resource's type (a bulk list or a payload skipped the refusal).
    grant(user, {"http.POST": [EXAMPLE]}, "A")
    request = RequestFactory().post("/")
    request._dont_enforce_csrf_checks = True
    request.user = user

    with pytest.raises(access.ReservedContext):
        authorize_write(request, EXAMPLE, ["__SOME_CONTEXT__"], resource)


def _model_selects(captured):
    table = ExampleAccessControlledModel._meta.db_table
    return [
        q["sql"]
        for q in captured
        if q["sql"].lstrip().upper().startswith("SELECT") and table in q["sql"]
    ]


@pytest.mark.parametrize("operation", ["create", "update"])
def test_a_checked_save_reads_its_row_as_few_times_as_it_must(user, operation):
    # An update reads the stored column before the save; then one read of the
    # saved row (through the queryset, the base manager only if it left it).
    from django.db import connection
    from django.test.utils import CaptureQueriesContext

    grant(user, {"http.POST": [EXAMPLE], "http.PATCH": [EXAMPLE]}, "A")
    request = RequestFactory().post("/")
    request._dont_enforce_csrf_checks = True
    request.user = user
    access.policy_for(request)  # built before, as by the request-level check
    obj = make("a", "A")

    with CaptureQueriesContext(connection) as captured:
        if operation == "create":
            save_checked(
                request,
                EXAMPLE,
                instance=None,
                model=ExampleAccessControlledModel,
                save=lambda: ExampleAccessControlledModel.objects.create(
                    name="b", rbac_context="A"
                ),
            )
        else:
            obj.name = "b"
            save_checked(request, EXAMPLE, instance=obj, save=obj.save)

    assert len(_model_selects(captured)) == (1 if operation == "create" else 2)


@pytest.mark.parametrize(
    "contexts, outcome",
    [
        ("projA", None),
        ("pr", access.AccessDenied),  # not a character of "projA"
        ("__x", access.ReservedContext),
    ],
)
def test_a_bare_string_names_one_context(user, contexts, outcome):
    # A str from contexts_from or given to authorize_write is one context, not
    # its characters.
    grant(user, {"http.POST": [EXAMPLE]}, "projA")
    grant(user, {"http.POST": [EXAMPLE]}, "p")

    def post():
        request = RequestFactory().post("/")
        request._dont_enforce_csrf_checks = True
        request.user = user
        return request

    checks = [
        lambda: authorize_write(post(), EXAMPLE, contexts, {"name": "x"}),
        lambda: access.authorize_request(
            post(),
            Permission("http.POST", EXAMPLE),
            *access.request_contexts(
                "POST",
                {"name": "x"},
                access.call_contexts_from(lambda body: contexts, {}),
                put_keeps_context=False,
            )[:2],
            list_request=False,
        ),
    ]
    for check in checks:
        if outcome is None:
            check()
        else:
            with pytest.raises(outcome):
                check()


@pytest.mark.parametrize("context", ["B", "__x"])
@pytest.mark.parametrize(
    "returns",
    [
        lambda obj: None,  # e.g. save=obj.save
        lambda obj: "saved",
        lambda obj: [obj, None],
        # Only an instance, a list or tuple of them, or a QuerySet; never empty.
        lambda obj: {},
        lambda obj: "",
        lambda obj: (),
        lambda obj: [],
        lambda obj: b"",
        lambda obj: iter([obj]),
        lambda obj: {obj: 1},
        lambda obj: ExampleAccessControlledModel.objects.none(),
    ],
    ids=[
        "none",
        "not-an-instance",
        "list-with-none",
        "empty-mapping",
        "empty-str",
        "empty-tuple",
        "empty-list",
        "empty-bytes",
        "iterator",
        "mapping",
        "empty-queryset",
    ],
)
@pytest.mark.django_db
def test_a_create_whose_save_returns_no_instance_fails_closed(user, context, returns):
    # A create's save must return what it created: anything else could not be
    # checked, so it is rolled back with an error naming the contract (it was
    # saved unchecked, in a context the user may not write or a reserved one).
    grant(user, {"http.POST": [EXAMPLE]}, "A")
    request = RequestFactory().post("/")
    request._dont_enforce_csrf_checks = True
    request.user = user
    obj = ExampleAccessControlledModel(name="x", rbac_context=context)

    def save():
        obj.save()
        return returns(obj)

    with pytest.raises(TypeError, match="must return the created"):
        save_checked(
            request,
            EXAMPLE,
            instance=None,
            model=ExampleAccessControlledModel,
            save=save,
        )
    assert not ExampleAccessControlledModel.objects.exists()


@pytest.mark.parametrize("auth", ["django_auth", "auth_class"])
def test_an_inactive_authenticated_user_is_anonymous(user, settings, auth):
    # request.auth an inactive user (django_auth with AllowAllUsersModelBackend,
    # or an auth class returning one): anonymous, as DRF has it (401).
    settings.AUTHENTICATION_BACKENDS = [
        "django.contrib.auth.backends.AllowAllUsersModelBackend"
    ]
    grant(user, {"http.GET": [f"{EXAMPLE}/list"]}, "A")
    user.is_active = False
    user.save()
    if auth == "django_auth":
        response = client(user).get("/blocks/session-authed/examples")
    else:
        response = client().get(
            "/blocks/authed/examples", headers={"X-User": user.username}
        )

    assert response.status_code == 401, response.content


@pytest.mark.parametrize(
    "returns",
    [
        lambda obj: obj,
        lambda obj: [obj],
        lambda obj: (obj,),
        lambda obj: ExampleAccessControlledModel.objects.filter(pk=obj.pk),
    ],
    ids=["instance", "list", "tuple", "queryset"],
)
@pytest.mark.django_db
def test_a_create_returning_what_it_created_is_checked(user, returns):
    grant(user, {"http.POST": [EXAMPLE]}, "A")
    request = RequestFactory().post("/")
    request._dont_enforce_csrf_checks = True
    request.user = user

    def create(context):
        def save():
            obj = ExampleAccessControlledModel.objects.create(
                name=context, rbac_context=context
            )
            return returns(obj)

        return save_checked(
            request,
            EXAMPLE,
            instance=None,
            model=ExampleAccessControlledModel,
            save=save,
        )

    create("A")
    with pytest.raises(access.AccessDenied):
        create("B")
    assert list(
        ExampleAccessControlledModel.objects.values_list("name", flat=True)
    ) == ["A"]


@pytest.mark.parametrize("anonymous", [False, True])
def test_a_permission_denied_is_the_access_error_it_stands_for(user, anonymous):
    # _options_denials raises Django's PermissionDenied in place of an
    # AccessError, for scrudful; one that reaches the API is answered as that
    # error, never as Django's HTML 403.
    from django.core.exceptions import PermissionDenied

    request = RequestFactory().get("/")
    request.user = AnonymousUser() if anonymous else user
    try:
        raise PermissionDenied("x") from access.ObjectNotFound()
    except PermissionDenied as exc:
        hidden = api.on_exception(request, exc)
    try:
        raise PermissionDenied("x") from access.AccessDenied()
    except PermissionDenied as exc:
        denied = api.on_exception(request, exc)
    bare = api.on_exception(request, PermissionDenied())

    assert_problem(hidden, 404, "not_found", described=False)
    if anonymous:
        assert_problem(denied, 401, "not_authenticated", described=False)
        assert_problem(bare, 401, "not_authenticated", described=False)
    else:
        assert_problem(denied, 403, "permission_denied", described=False)
        assert_problem(bare, 403, "permission_denied", described=False)
