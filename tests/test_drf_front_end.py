"""The DRF front end's own pieces: the problem-details exception handler, the
scrudful configuration of AccessControlledModelViewSet and IsAuthorized's OPTIONS
rule. The HTTP contract itself is in tests/semantic."""

import json

import pytest
from django.core.exceptions import PermissionDenied as DjangoPermissionDenied
from django.http import Http404
from rest_framework import exceptions
from rest_framework.exceptions import ErrorDetail
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.test import APIRequestFactory
from rest_framework.views import APIView

from scoped_rbac import access, conf, rest, semantic
from scoped_rbac.models import Role
from scoped_rbac.permissions import IsAuthorized
from scoped_rbac.rest import AccessControlledModelViewSet, RoleViewSet

from .helpers import (
    EXAMPLE,
    PERMISSION_DENIED,
    NamedModelViewSet,
    call_view,
    grant,
    make_role,
)
from .models import ExampleAccessControlledModel

PROBLEM_JSON = "application/problem+json"


class Raises(APIView):
    """A plain (not scrudful) view raising `exc`."""

    permission_classes = [AllowAny]
    exc = None

    def get(self, request):
        raise self.exc


def raise_through_view(exc, accept="application/json"):
    view = type("RaisesNow", (Raises,), {"exc": exc}).as_view()
    request = APIRequestFactory().get("/", HTTP_ACCEPT=accept)
    return view(request).render()


def body(response):
    return json.loads(response.content)


def test_exception_handler_carries_scrudful_marker():
    from scrudful.rest_framework import exception_handler as scrudful_handler

    assert rest.exception_handler.scrudful_error_links is True
    assert rest.exception_handler.__wrapped__ is scrudful_handler
    assert rest.exception_handler.__name__ == "exception_handler"
    assert "scoped-rbac" in rest.exception_handler.__doc__


@pytest.mark.parametrize(
    "exc, status, code, detail",
    [
        (exceptions.NotAuthenticated(), 401, "not_authenticated", "Unauthorized"),
        (exceptions.AuthenticationFailed(), 401, "not_authenticated", "Unauthorized"),
        (exceptions.PermissionDenied(), 403, "permission_denied", PERMISSION_DENIED),
        (exceptions.PermissionDenied("Locked."), 403, "permission_denied", "Locked."),
        (DjangoPermissionDenied(), 403, "permission_denied", PERMISSION_DENIED),
        (exceptions.NotFound(), 404, "not_found", "Not found."),
        (Http404(), 404, "not_found", "Not found."),
        (exceptions.MethodNotAllowed("PATCH"), 405, "method_not_allowed", None),
        (exceptions.ParseError("JSON parse error"), 400, "parse_error", None),
        (exceptions.Throttled(), 429, "throttled", "Request was throttled."),
        (
            exceptions.ValidationError(
                access.ReservedContext.default_message,
                code=access.ReservedContext.code,
            ),
            400,
            "reserved_rbac_context",
            access.ReservedContext.default_message,
        ),
        (
            exceptions.ValidationError(
                access.PrimaryKeyChanged.default_message,
                code=access.PrimaryKeyChanged.code,
            ),
            400,
            "primary_key_changed",
            access.PrimaryKeyChanged.default_message,
        ),
    ],
)
def test_exceptions_become_problem_details(exc, status, code, detail):
    response = raise_through_view(exc)

    assert response.status_code == status
    assert response["Content-Type"] == PROBLEM_JSON
    # A view without scrudful's error entity gets the problem Links too.
    assert response["Link"] == rest.PROBLEM_LINKS
    payload = body(response)
    assert payload["type"] == "about:blank"
    assert payload["status"] == status
    assert payload["code"] == code
    assert payload["detail"] == (detail or payload["title"])


def test_problem_is_json_whatever_renderer_was_negotiated():
    response = raise_through_view(exceptions.NotFound(), accept="text/html")

    assert response["Content-Type"] == PROBLEM_JSON
    assert body(response)["code"] == "not_found"


def test_validation_errors_are_keyed_by_dotted_path():
    detail = {
        "name": [ErrorDetail("Too long.", code="max_length")],
        "non_field_errors": [ErrorDetail("Bad pair.", code="unique")],
        "nested": {
            "inner": [ErrorDetail("Wrong type.", code="incorrect_type")],
            "non_field_errors": [ErrorDetail("Nope.", code="invalid")],
        },
        "items": [{}, {"label": [ErrorDetail("Required.", code="required")]}],
        "tags": {0: [ErrorDetail("Null.", code="null")]},
        "role": [ErrorDetail("Not a role of this API.", code="scoped_rbac_invalid")],
    }

    payload = body(raise_through_view(exceptions.ValidationError(detail)))

    def canonical(code):
        return {"code": code, "message": rest.problems.VALIDATION_MESSAGES[code]}

    assert payload["status"] == 400
    assert payload["code"] == "invalid"
    assert payload["detail"] == "Invalid input."
    assert payload["errors"] == {
        "name": [canonical("max_length")],
        "": [canonical("invalid")],
        "nested.inner": [canonical("invalid")],
        "nested": [canonical("invalid")],
        "items.1.label": [canonical("required")],
        "tags.0": [canonical("null")],
        "role": [{"code": "invalid", "message": "Not a role of this API."}],
    }


def test_top_level_list_of_errors_is_non_field():
    payload = body(
        raise_through_view(
            exceptions.ValidationError(["One.", ErrorDetail("Two.", code="blank")])
        )
    )

    assert payload["errors"] == {
        "": [
            {"code": "invalid", "message": "This value is not valid."},
            {"code": "blank", "message": "This field may not be blank."},
        ]
    }


def test_other_exceptions_are_left_to_django():
    with pytest.raises(ValueError):
        raise_through_view(ValueError("boom"))


def test_uniform_errors_off_leaves_drf_bodies(monkeypatch):
    monkeypatch.setattr(
        conf, "RESOLVED_SETTINGS", conf.Settings([{"UNIFORM_ERRORS": False}])
    )

    response = raise_through_view(exceptions.NotFound())

    assert response.status_code == 404
    assert response["Content-Type"] != PROBLEM_JSON
    assert body(response) == {"detail": "Not found."}


# AccessError from the save hooks: the DRF equivalent, same code


def raising_hook(error):
    class Hooked(NamedModelViewSet):
        def check_not_reserved_context(self, instance):
            raise error

    return Hooked


@pytest.mark.parametrize(
    "error, status, code",
    [
        (access.AccessDenied(), 403, "permission_denied"),
        (access.ObjectNotFound(), 404, "not_found"),
        (access.ReservedContext(), 400, "reserved_rbac_context"),
        (access.PrimaryKeyChanged(), 400, "primary_key_changed"),
    ],
)
@pytest.mark.parametrize("method", ["post", "patch"])
@pytest.mark.django_db
def test_access_errors_from_saves_keep_their_code(user, error, status, code, method):
    grant(user, {"http.POST": [EXAMPLE], "http.PATCH": [EXAMPLE]}, "A")
    target = ExampleAccessControlledModel.objects.create(name="x", rbac_context="A")

    response = call_view(
        raising_hook(error),
        user,
        method,
        {"name": "y", "rbac_context": "A"},
        pk=None if method == "post" else target.pk,
    )

    assert response.status_code == status, response.content
    assert body(response)["code"] == code
    assert body(response)["detail"] == error.message
    # Rolled back.
    assert list(ExampleAccessControlledModel.objects.values_list("name")) == [("x",)]


# The scrudful configuration


@pytest.mark.django_db
def test_role_viewsets_take_validators_from_the_object():
    role = make_role({}, "A")
    meta = RoleViewSet.Meta

    assert meta.object_validators is True
    assert meta.etag_func(role) == role.etag
    assert meta.last_modified_func(role) == role.modified_at
    assert meta.error == rest.problems.problem_entity()


def test_a_model_without_validators_gets_no_preconditions():
    meta = NamedModelViewSet.Meta

    assert meta.object_validators is False
    assert getattr(meta, "etag_func", None) is None
    assert getattr(meta, "last_modified_func", None) is None
    assert meta.href_func is not None


def test_a_declared_meta_overrides_and_is_inherited():
    def etag(obj):
        return "custom"

    class Custom(RoleViewSet):
        class Meta:
            etag_func = etag

    class Child(Custom):
        pass

    for viewset in (Custom, Child):
        assert viewset.Meta.etag_func is etag
        assert viewset.Meta.object_validators is True
        assert viewset.Meta.last_modified_func is not None


def test_declaring_object_validators_off_drops_the_object_defaults():
    class Unconditional(RoleViewSet):
        class Meta:
            object_validators = False

    assert getattr(Unconditional.Meta, "etag_func", None) is None
    assert getattr(Unconditional.Meta, "last_modified_func", None) is None


def test_served_by_records_drf_when_the_class_is_created():
    assert "drf" in semantic.served_by["rbac.Role"]
    assert "drf" in semantic.served_by["rbac.Role.list"]
    assert "drf" in semantic.served_by["rbac.RoleAssignment"]
    assert "drf" in semantic.served_by["rbac.Policy"]


class RequestIRIViewSet(AccessControlledModelViewSet):
    """Its IRI needs the request: its Links are computed per request."""

    queryset = ExampleAccessControlledModel.objects.all()

    @property
    def resource_type_iri(self):
        return self.request.iri


class SlashIRIViewSet(AccessControlledModelViewSet):
    queryset = ExampleAccessControlledModel.objects.all()
    resource_type_iri = "https://example.com/vocab/Thing"


def test_links_of_an_iri_known_only_per_request():
    request = APIRequestFactory().get("/")
    request.iri = "rbac.Role"
    view = RequestIRIViewSet()
    view.request = request
    meta = RequestIRIViewSet.Meta

    assert meta.schema_link_or_func(view, request) == semantic.schema_link(
        request, "rbac.Role"
    )
    assert meta.list_context_link_or_func(view, request) == semantic.context_link(
        request, "rbac.Role.list"
    )
    request.iri = "https://example.com/vocab/Thing"
    assert meta.schema_link_or_func(view, request) is None


def test_an_iri_with_a_slash_gets_no_links():
    assert getattr(SlashIRIViewSet.Meta, "schema_link_or_func", None) is None
    assert "https://example.com/vocab/Thing" not in semantic.served_by


# IsAuthorized: OPTIONS and unserved methods


class Described(AccessControlledModelViewSet):
    queryset = Role.objects.all()
    resource_type_iri = "rbac.Role"
    permission_classes = [IsAuthorized]


def described(method, user):
    """A `Described` list view for a `method` request by `user` (GET only is
    served)."""
    request = APIRequestFactory().generic(method, "/")
    request.user = user
    view = Described()
    view.get = view.list
    view.action = "list" if method == "GET" else None
    return request, view


@pytest.mark.parametrize("method", ["OPTIONS", "DELETE"])
@pytest.mark.django_db
def test_options_and_unserved_methods_need_no_grant(user, method):
    request, view = described(method, user)

    assert IsAuthorized().has_permission(request, view) is True


@pytest.mark.django_db
def test_a_served_method_still_needs_a_grant(user):
    request, view = described("GET", user)

    assert IsAuthorized().has_permission(request, view) is False


def test_allow_is_sent_only_on_options_and_405():
    class Plain(rest.SemanticHTTPHeaders, APIView):
        permission_classes = [AllowAny]

        def get(self, request):
            return Response({})

    view = Plain.as_view()
    factory = APIRequestFactory()

    assert "Allow" not in view(factory.get("/"))
    assert "Allow" in view(factory.options("/"))
    assert "Allow" in view(factory.delete("/"))


# JSON whatever the request asks for (P3-18)


def test_json_only_negotiation_picks_the_first_json_renderer():
    from rest_framework.renderers import BrowsableAPIRenderer, JSONRenderer

    request = APIRequestFactory().get("/?format=api", HTTP_ACCEPT="text/html")
    browsable, json_renderer = BrowsableAPIRenderer(), JSONRenderer()
    negotiation = rest.JSONOnlyNegotiation()

    assert negotiation.select_renderer(request, [browsable, json_renderer]) == (
        json_renderer,
        "application/json",
    )
    # A format suffix in the path selects as DRF does: 404 when none has it.
    assert negotiation.select_renderer(
        request, [browsable, json_renderer], format_suffix="json"
    ) == (json_renderer, "application/json")
    with pytest.raises(Http404):
        negotiation.select_renderer(request, [json_renderer], format_suffix="api")
    # Without a JSON renderer, the first one (never a 406).
    assert negotiation.select_renderer(request, [browsable]) == (
        browsable,
        browsable.media_type,
    )


def test_the_views_render_json_only_by_default():
    from rest_framework.renderers import JSONRenderer

    for view in (AccessControlledModelViewSet, RoleViewSet, rest.UserRbacPolicyView):
        assert view.renderer_classes == [JSONRenderer]
        assert view.content_negotiation_class is rest.JSONOnlyNegotiation


# Access errors raised by an adopter's own DRF code (e.g. a view calling
# access.authorized_list itself) are answered as the front ends answer them.


class Teapot(access.AccessError):
    code = "teapot"
    default_message = "An adopter's own access error."


ACCESS_ERRORS = [
    access.AccessDenied(),
    access.AccessDenied("Custom denial."),
    access.ObjectNotFound(),
    access.ReservedContext(),
    access.PrimaryKeyChanged(),
    access.ConditionalListTooLarge(),
    Teapot(),
]


def _ninja_answer(exc, user):
    from django.test import RequestFactory

    from .urls import ninja_api

    request = RequestFactory().get("/")
    request.user = user
    return ninja_api.on_exception(request, exc)


@pytest.mark.parametrize("anonymous", [False, True], ids=["user", "anonymous"])
@pytest.mark.parametrize("exc", ACCESS_ERRORS, ids=lambda e: type(e).__name__)
@pytest.mark.django_db
def test_access_errors_are_answered_as_ninja_answers_them(user, exc, anonymous):
    from django.contrib.auth.models import AnonymousUser
    from rest_framework.test import force_authenticate

    view = type("RaisesNow", (Raises,), {"exc": exc}).as_view()
    request = APIRequestFactory().get("/")
    if not anonymous:
        force_authenticate(request, user=user)

    drf = view(request).render()
    ninja = _ninja_answer(exc, AnonymousUser() if anonymous else user)

    assert drf.status_code == ninja.status_code, drf.content
    assert drf["Content-Type"] == ninja["Content-Type"] == PROBLEM_JSON
    assert body(drf) == json.loads(ninja.content)


class ListsItself(APIView):
    """An adopter's view filtering a list with the access core itself."""

    permission_classes = [AllowAny]

    def get(self, request):
        from scoped_rbac.policy import Permission

        listed = access.authorized_list(
            request,
            ExampleAccessControlledModel.objects.all(),
            Permission("http.GET", f"{EXAMPLE}/list"),
        )
        return Response({"count": listed.count()})


@pytest.mark.django_db
def test_an_adopter_view_calling_the_access_core_gets_its_errors(user, monkeypatch):
    from rest_framework.test import force_authenticate

    sources = conf.scoped_rbac_settings().sources
    monkeypatch.setattr(
        conf,
        "RESOLVED_SETTINGS",
        conf.Settings([*sources, {"CONDITIONAL_LIST_MAX_ROWS": 1}]),
    )

    def get():
        request = APIRequestFactory().get("/")
        force_authenticate(request, user=user)
        return ListsItself.as_view()(request).render()

    denied = get()
    assert denied.status_code == 403, denied.content
    assert body(denied)["code"] == "permission_denied"

    grant(user, {"http.GET": {f"{EXAMPLE}/list": {"condition": "name != ''"}}}, "A")
    for name in ("a", "b"):
        ExampleAccessControlledModel.objects.create(name=name, rbac_context="A")
    too_large = get()
    assert too_large.status_code == 400, too_large.content
    assert body(too_large) == json.loads(
        _ninja_answer(access.ConditionalListTooLarge(), user).content
    )


@pytest.mark.parametrize("authentication", ["basic", "session"])
def test_an_unauthenticated_access_denial_is_answered_as_drfs_own(authentication):
    # As DRF's own NotAuthenticated through this handler: 401, with the
    # authenticator's challenge when it has one (Basic), without one otherwise.
    from rest_framework.authentication import (
        BasicAuthentication,
        SessionAuthentication,
    )
    from rest_framework.permissions import IsAuthenticated

    classes = {"basic": BasicAuthentication, "session": SessionAuthentication}
    attrs = {"authentication_classes": [classes[authentication]]}
    raises = type("RaisesNow", (Raises,), {**attrs, "exc": access.AccessDenied()})
    denies = type(
        "DeniesNow", (Raises,), {**attrs, "permission_classes": [IsAuthenticated]}
    )

    ours = raises.as_view()(APIRequestFactory().get("/")).render()
    drfs = denies.as_view()(APIRequestFactory().get("/")).render()

    assert ours.status_code == drfs.status_code == 401
    assert ours.headers.get("WWW-Authenticate") == drfs.headers.get("WWW-Authenticate")
    if authentication == "basic":
        assert ours["WWW-Authenticate"] == 'Basic realm="api"'
    assert body(ours) == body(drfs)


def _spellings():
    import itertools
    import random

    alphabet = [
        "0",
        "1",
        "9",
        "_",
        ".",
        "+",
        "-",
        " ",
        " ",
        "\x1c",
        "　",
        "٣",
        "１",
        "e",
        "x",
        "\t",
        " ",
        "​",
    ]
    rng = random.Random(1103)
    found = {
        "".join(p) for n in range(1, 4) for p in itertools.product(alphabet, repeat=n)
    }
    found |= {
        "".join(rng.choice(alphabet) for _ in range(rng.randint(4, 9)))
        for _ in range(3000)
    }
    found |= {"1_000.000", "007", "0" * 40 + "3", "1" * 30, "-0.0", " +1 ", "1.0_0"}
    return sorted(found)


def test_page_parameters_read_integers_as_pydantic_does():
    # ninja's page parameters are pydantic ints (lax, from a query string): DRF's
    # RbacPagination (scrudful 0.7's ScrudfulPagination) reads exactly what they
    # read, as the same value.
    from types import SimpleNamespace

    from pydantic import TypeAdapter, ValidationError

    as_int = TypeAdapter(int)
    pagination = rest.RbacPagination()
    for raw in _spellings():
        try:
            expected = as_int.validate_python(raw)
        except ValidationError:
            expected = None
        request = SimpleNamespace(query_params={"page": raw})
        value, error = pagination._parse_parameter(request, "page", 1, None)
        if expected is None:
            assert (value, error.code) == (None, "invalid"), repr(raw)
        elif expected < 1:
            assert (value, error.code) == (None, "min_value"), repr(raw)
        else:
            assert (value, error) == (expected, None), repr(raw)


def test_rbac_pagination_reports_both_bad_page_parameters():
    # An overridden _integer would make scrudful 0.7 report the first one only.
    from types import SimpleNamespace

    from rest_framework.request import Request

    request = Request(APIRequestFactory().get("/", {"page": "x", "page_size": "0"}))
    view = SimpleNamespace(Meta=SimpleNamespace(href_func=lambda *args: "/x"))
    with pytest.raises(exceptions.ValidationError) as raised:
        rest.RbacPagination().paginate_queryset([], request, view)

    detail = raised.value.detail
    assert {name: [e.code for e in errors] for name, errors in detail.items()} == {
        "page": ["invalid"],
        "page_size": ["min_value"],
    }


@pytest.mark.django_db
def test_contexts_from_of_the_serializer_get_serializer_class_gives(user):
    # A viewset choosing its serializer in get_serializer_class (no
    # serializer_class): IsAuthorized reads that serializer's contexts_from.
    from .helpers import call_view
    from .models import ExampleWithMultipleContexts
    from .multi_example import MultiSerializer, MultiViewSet

    class Dynamic(MultiViewSet):
        serializer_class = None

        def get_serializer_class(self):
            return MultiSerializer

    iri = ExampleWithMultipleContexts.resource_type.iri
    grant(user, {"http.POST": [iri], "http.GET": [iri]}, "A")

    response = call_view(Dynamic, user, "post", {"context_1": "A", "context_2": "A"})

    assert response.status_code == 201, response.content
