"""
``scoped_rbac.ninja.crud_router`` and scoped-rbac's own ninja endpoints
(``scoped_rbac.ninja.api``), through the test URLconf's ``/ninja/`` mount, and their
parity with the DRF mount for what the contract suite does not cover.
"""

import json

import pytest
from django.test import Client
from django.utils.http import quote_etag
from ninja import Schema

from scoped_rbac import iris, problems, semantic
from scoped_rbac.models import Role, RoleAssignment
from scoped_rbac.ninja import crud_router
from scoped_rbac.ninja.schemas import RoleIn, RoleOut, RolePatch
from scoped_rbac.rbac_contexts import SOME_CONTEXT

from .helpers import EXAMPLE, PERMISSION_DENIED, RA, ROLE, assign, grant, make_role
from .models import ExampleAccessControlledModel
from .semantic.exchanges import MOUNTS, call
from .worked_example import example_etag

ROLES = "/ninja/scoped-rbac/roles/"
FRONT_ENDS = ["drf", "ninja"]
EDIT = ["http.GET", "http.POST", "http.PUT", "http.PATCH", "http.DELETE"]

pytestmark = pytest.mark.django_db


def client(user=None):
    c = Client()
    if user is not None:
        c.force_login(user)
    return c


def send(user, method, url, body=None, **headers):
    kwargs = {"headers": headers}
    if body is not None:
        kwargs["data"] = body if isinstance(body, str) else json.dumps(body)
        kwargs["content_type"] = "application/json"
    return client(user).generic(method, url, **kwargs)


def if_match(obj):
    return {"If-Match": quote_etag(obj.etag)}


@pytest.fixture
def editor(user):
    grant(user, {m: [ROLE, f"{ROLE}/list"] for m in EDIT}, "A")
    return user


# One test per operation, on the roles crud_router.


def test_list(editor):
    in_a = [make_role({"n": n}, "A") for n in range(2)]
    make_role({}, "B")

    response = send(editor, "GET", ROLES)

    assert response.status_code == 200, response.content
    body = response.json()
    assert body["count"] == 2
    assert [entry["content"]["definition"] for entry in body["content"]] == [
        r.definition for r in in_a
    ]


def test_head_list(editor):
    response = send(editor, "HEAD", ROLES)

    assert response.status_code == 200
    assert response.content == b""


def test_create(editor):
    response = send(editor, "POST", ROLES, {"rbac_context": "A", "definition": {}})

    assert response.status_code == 201, response.content
    created = Role.objects.get(rbac_context="A", definition={})
    assert response["Location"] == f"http://testserver{ROLES}{created.pk}/"
    assert response["ETag"] == quote_etag(created.etag)


def test_retrieve(editor):
    role = make_role({"x": ["y"]}, "A")

    response = send(editor, "GET", f"{ROLES}{role.pk}/")

    assert response.status_code == 200, response.content
    assert response.json() == {
        "url": f"http://testserver{ROLES}{role.pk}/",
        "rbac_context": "A",
        "definition": {"x": ["y"]},
    }


def test_head_item(editor):
    role = make_role({}, "A")

    response = send(editor, "HEAD", f"{ROLES}{role.pk}/")

    assert response.status_code == 200
    assert response.content == b""
    assert response["ETag"] == quote_etag(role.etag)


def test_put(editor):
    role = make_role({}, "A")

    response = send(
        editor,
        "PUT",
        f"{ROLES}{role.pk}/",
        {"rbac_context": "A", "definition": {"a": ["b"]}},
        **if_match(role),
    )

    role.refresh_from_db()
    assert response.status_code == 200, response.content
    assert role.definition == {"a": ["b"]}
    assert response["ETag"] == quote_etag(role.etag)


def test_put_without_rbac_context_keeps_it_as_drf_does(user):
    # DRF's ModelSerializer skips an omitted field that is not required, and
    # gates the PUT in the body's (default) context "".
    grant(user, {"http.PUT": [ROLE]}, "", "A")
    grant(user, {"http.GET": [ROLE]}, "A")
    for front_end in FRONT_ENDS:
        role = make_role({}, "A")
        exchange = call(
            front_end,
            user,
            "PUT",
            f"scoped-rbac/roles/{role.pk}/",
            json={"definition": {"a": ["b"]}},
            headers=if_match(role),
        )
        role.refresh_from_db()
        assert exchange.status == 200, (front_end, exchange)
        assert (role.rbac_context, role.definition) == ("A", {"a": ["b"]})


def test_patch(editor):
    role = make_role({"keep": ["me"]}, "A")

    response = send(
        editor, "PATCH", f"{ROLES}{role.pk}/", {"rbac_context": "A"}, **if_match(role)
    )

    role.refresh_from_db()
    assert response.status_code == 200, response.content
    assert role.definition == {"keep": ["me"]}


def test_delete(editor):
    role = make_role({}, "A")

    response = send(editor, "DELETE", f"{ROLES}{role.pk}/", **if_match(role))

    assert response.status_code == 204, response.content
    assert not Role.objects.filter(pk=role.pk).exists()


def test_user_rbac_policy(user):
    grant(user, {"http.GET": [ROLE]}, "A")

    response = send(user, "GET", "/ninja/scoped-rbac/user-rbac-policy/")

    assert response.status_code == 200
    assert response.json()["A"]["http.GET"] == {ROLE: True}


def test_role_assignment_accepts_either_mounts_role_iri(user, django_user_model):
    root = django_user_model.objects.create(username="root", is_superuser=True)
    role = make_role({}, "A")
    for mount in MOUNTS.values():
        response = send(
            root,
            "POST",
            "/ninja/scoped-rbac/role-assignments/",
            {
                "rbac_context": "A",
                "user": iris.default_user_iri(None, user),
                "role": f"http://testserver{mount}scoped-rbac/roles/{role.pk}/",
            },
        )
        assert response.status_code == 201, response.content
        # Answered with the ninja mount's IRI.
        assert response.json()["role"] == f"http://testserver{ROLES}{role.pk}/"
    assert RoleAssignment.objects.filter(role=role, user=user).count() == 2


# The registry


@pytest.fixture
def clean_registry(monkeypatch):
    monkeypatch.setattr(semantic, "_explicit_schemas", {})
    monkeypatch.setattr(semantic, "_generated_schemas", {})
    monkeypatch.setattr(semantic, "served_by", {})


def test_crud_router_registers_served_by_and_schema(clean_registry):
    crud_router(
        model=Role,
        iri="app.Thing",
        schema_in=RoleIn,
        schema_out=RoleOut,
        url_name="thing-detail",
    )

    assert semantic.served_by == {"app.Thing": {"ninja"}, "app.Thing.list": {"ninja"}}
    assert not semantic.has_explicit_schema("app.Thing")
    assert semantic.schema_for("app.Thing") == RoleOut.model_json_schema()


def test_crud_router_explicit_schema(clean_registry):
    schema = {"type": "object", "title": "Thing"}

    crud_router(
        model=Role,
        iri="app.Thing",
        schema_in=RoleIn,
        schema_out=RoleOut,
        schema_patch=RolePatch,
        url_name="thing-detail",
        schema=schema,
    )

    assert semantic.has_explicit_schema("app.Thing")
    assert semantic.schema_for("app.Thing") == schema


def test_drf_registers_a_generated_schema_from_the_serializer():
    from rest_framework.schemas.openapi import AutoSchema

    from scoped_rbac.serializers import RoleSerializer

    generated = semantic._generated_schemas[ROLE]["drf"]
    assert generated() == AutoSchema().map_serializer(RoleSerializer())
    # The shipped schema still wins.
    assert semantic.schema_for(ROLE) == semantic.shipped_schema(ROLE)


def test_the_test_urlconf_passes_e001():
    from django.core import checks

    assert [e for e in checks.run_checks() if e.id == "scoped_rbac.E001"] == []
    assert semantic.served_by[EXAMPLE] == {"drf", "ninja"}
    assert semantic.served_by[ROLE] == {"drf", "ninja"}


# Parity with DRF beyond the contract suite


def assert_same(exchanges):
    drf, ninja = exchanges
    assert drf == ninja, (drf, ninja)
    return drf


def both(user, method, path, *, setup=None, **kwargs):
    exchanges = []
    for front_end in FRONT_ENDS:
        args = setup() if setup is not None else {}
        exchanges.append(call(front_end, user, method, path.format(**args), **kwargs))
    return exchanges


INVALID = [
    pytest.param(
        "scoped-rbac/roles/",
        {"definition": "x"},
        {"definition": [("invalid", "This value is not valid.")]},
        id="definition-not-an-object",
    ),
    pytest.param(
        "scoped-rbac/roles/",
        {"definition": [1]},
        {"definition": [("invalid", "This value is not valid.")]},
        id="definition-a-list",
    ),
    pytest.param(
        "scoped-rbac/roles/",
        {"rbac_context": None, "definition": None},
        {
            "rbac_context": [("null", "This field may not be null.")],
            "definition": [("null", "This field may not be null.")],
        },
        id="nulls",
    ),
    pytest.param(
        "scoped-rbac/roles/",
        {},
        {"definition": [("required", "This field is required.")]},
        id="missing",
    ),
    pytest.param(
        "scoped-rbac/roles/",
        {"rbac_context": True, "definition": {}},
        {"rbac_context": [("invalid", "This value is not valid.")]},
        id="bool-context",
    ),
    pytest.param(
        "scoped-rbac/roles/",
        {"rbac_context": ["A"], "definition": {}},
        {"rbac_context": [("invalid", "This value is not valid.")]},
        id="list-context",
    ),
    pytest.param(
        "scoped-rbac/roles/",
        {"rbac_context": "A\x00", "definition": {}},
        {"rbac_context": [("invalid", "This value is not valid.")]},
        id="null-character",
    ),
    pytest.param(
        "scoped-rbac/roles/",
        {"rbac_context": "x" * 2049 + "\x00", "definition": {}},
        {
            "rbac_context": [
                ("max_length", "This value is too long."),
                ("invalid", "This value is not valid."),
            ]
        },
        id="too-long-and-null-character",
    ),
    pytest.param(
        "scoped-rbac/roles/",
        [1],
        {"": [("invalid", "This value is not valid.")]},
        id="body-a-list",
    ),
    pytest.param(
        "scoped-rbac/roles/",
        "x",
        {"": [("invalid", "This value is not valid.")]},
        id="body-a-string",
    ),
    pytest.param(
        "scoped-rbac/role-assignments/",
        {"rbac_context": "A"},
        {
            "user": [("required", "This field is required.")],
            "role": [("required", "This field is required.")],
        },
        id="ra-missing",
    ),
    pytest.param(
        "scoped-rbac/role-assignments/",
        {"rbac_context": "A", "user": 5, "role": None},
        {
            "user": [("invalid", "This value is not valid.")],
            "role": [("null", "This field may not be null.")],
        },
        id="ra-wrong-types",
    ),
    pytest.param(
        "scoped-rbac/role-assignments/",
        {
            "rbac_context": "A",
            "user": "urn:scoped-rbac:user:01",
            "role": "http://testserver/drf/scoped-rbac/roles/01/",
        },
        {
            "user": [("invalid", "Not a user of this API.")],
            "role": [("invalid", "Not a role of this API.")],
        },
        id="ra-non-canonical-iris",
    ),
    pytest.param(
        "scoped-rbac/role-assignments/",
        {"rbac_context": "A", "user": "", "role": "http://elsewhere/roles/1/"},
        {
            "user": [("invalid", "Not a user of this API.")],
            "role": [("invalid", "Not a role of this API.")],
        },
        id="ra-bad-iris",
    ),
]


@pytest.mark.parametrize("path, body, errors", INVALID)
def test_validation_error_parity(django_user_model, path, body, errors):
    root = django_user_model.objects.create(username="root", is_superuser=True)
    make_role({}, "A")  # pk 1 exists, for the non-canonical IRIs

    exchange = assert_same(both(root, "POST", path, json=body))

    assert exchange.status == 400
    assert exchange.body["errors"] == {
        field: [{"code": code, "message": message} for code, message in pairs]
        for field, pairs in errors.items()
    }


@pytest.mark.parametrize(
    "body, stored",
    [
        ({"rbac_context": 5, "definition": {}}, "5"),
        ({"rbac_context": 1.5, "definition": {}}, "1.5"),
        ({"rbac_context": "  A ", "definition": {}}, "A"),
        ({"rbac_context": "   ", "definition": {}}, ""),
        ({"definition": {}, "url": "ignored", "other": 1}, ""),
    ],
)
def test_accepts_what_drf_accepts(django_user_model, body, stored):
    root = django_user_model.objects.create(username="root", is_superuser=True)

    for front_end in FRONT_ENDS:
        exchange = call(front_end, root, "POST", "scoped-rbac/roles/", json=body)
        assert exchange.status == 201, (front_end, exchange)
        assert exchange.body["rbac_context"] == stored
    assert Role.objects.filter(rbac_context=stored).count() == 2


def test_patch_validation_parity(editor):
    exchange = assert_same(
        both(
            editor,
            "PATCH",
            "scoped-rbac/roles/{pk}/",
            setup=lambda: {"pk": make_role({}, "A").pk},
            json={"definition": None, "rbac_context": 7},
            headers={"If-Match": "*"},
        )
    )

    assert exchange.status == 400
    assert exchange.body["errors"] == {
        "definition": [{"code": "null", "message": "This field may not be null."}]
    }


def test_authorization_precedes_validation(user):
    # P3-7: the request-level check runs on the raw body, before validation.
    grant(user, {"http.GET": [ROLE]}, "A")

    exchange = assert_same(
        both(user, "POST", "scoped-rbac/roles/", json={"definition": "x"})
    )

    assert exchange.status == 403
    assert exchange.body["detail"] == PERMISSION_DENIED


def test_the_gate_sees_the_raw_body(user):
    # The body omits rbac_context: a condition on it is undetermined (a deny), as
    # in DRF, not decided on the validated payload's default "".
    grant(user, {"http.POST": {ROLE: {"condition": 'rbac_context == ""'}}}, "")

    exchange = assert_same(
        both(user, "POST", "scoped-rbac/roles/", json={"definition": {}})
    )
    assert exchange.status == 403
    assert not Role.objects.filter(definition={}).exists()

    # Given, the condition holds.
    for front_end in FRONT_ENDS:
        exchange = call(
            front_end,
            user,
            "POST",
            "scoped-rbac/roles/",
            json={"rbac_context": "", "definition": {}},
        )
        assert exchange.status == 201, (front_end, exchange)


@pytest.mark.parametrize("body", ["[1]", '"x"', "null"])
def test_a_condition_on_a_body_that_is_not_an_object_fails_closed(user, body):
    # It has no fields to read: 403 in both (DRF answered 500 for a list).
    grant(user, {"http.POST": {ROLE: {"condition": 'rbac_context == ""'}}}, "")
    responses = [
        send(user, "POST", MOUNTS[front_end] + "scoped-rbac/roles/", body)
        for front_end in FRONT_ENDS
    ]

    assert [r.status_code for r in responses] == [403, 403]
    assert responses[0].json() == responses[1].json()


@pytest.mark.parametrize("body", ["null", "[]"])
def test_a_body_that_is_not_an_object_is_a_400_in_both(django_user_model, body):
    root = django_user_model.objects.create(username="root", is_superuser=True)
    responses = [
        send(root, "POST", MOUNTS[front_end] + "scoped-rbac/roles/", body)
        for front_end in FRONT_ENDS
    ]

    assert [r.status_code for r in responses] == [400, 400]
    assert responses[0].json() == responses[1].json()
    code = "null" if body == "null" else "invalid"
    assert responses[0].json()["errors"] == {
        "": [{"code": code, "message": problems.VALIDATION_MESSAGES[code]}]
    }


@pytest.mark.parametrize("method", ["POST", "PUT"])
def test_parse_error_precedes_the_gate(user, method):
    path = "scoped-rbac/roles/" + ("{pk}/" if method == "PUT" else "")
    exchanges = []
    for front_end in FRONT_ENDS:
        url = MOUNTS[front_end] + path.format(pk=make_role({}, "B").pk)
        response = send(user, method, url, "{not json", **{"If-Match": "*"})
        exchanges.append((response.status_code, response.json()))

    assert exchanges[0] == exchanges[1]
    assert exchanges[0][0] == 400
    assert exchanges[0][1]["code"] == "parse_error"


def test_patch_moving_to_a_forbidden_context_rolls_back_in_both(user):
    grant(user, {"http.GET": [ROLE], "http.PATCH": [ROLE]}, "A")

    exchange = assert_same(
        both(
            user,
            "PATCH",
            "scoped-rbac/roles/{pk}/",
            setup=lambda: {"pk": make_role({}, "A").pk},
            json={"rbac_context": "B"},
            headers={"If-Match": "*"},
        )
    )

    assert exchange.status == 403
    assert not Role.objects.filter(rbac_context="B").exists()


@pytest.mark.parametrize(
    "path",
    ["scoped-rbac/roles/", "scoped-rbac/roles/{pk}/", "scoped-rbac/user-rbac-policy/"],
)
@pytest.mark.parametrize("who", ["anonymous", "user"])
def test_method_not_allowed_is_byte_identical(user, path, who):
    # P3-9: ninja's 405 for a method no operation of the path routes.
    role = make_role({}, "A")
    responses = []
    for front_end in FRONT_ENDS:
        url = MOUNTS[front_end] + path.format(pk=role.pk)
        responses.append(send(None if who == "anonymous" else user, "TRACE", url))

    drf, ninja = responses
    assert ninja.status_code == drf.status_code == 405
    assert ninja.content == drf.content
    for header in ("Content-Type", "Link", "Allow", "Access-Control-Expose-Headers"):
        assert ninja.headers.get(header) == drf.headers.get(header), header


@pytest.mark.parametrize(
    "path",
    [
        "scoped-rbac/roles/",
        "scoped-rbac/roles/{pk}/",
        "scoped-rbac/role-assignments/",
        "scoped-rbac/role-assignments/{pk}/",
        "scoped-rbac/user-rbac-policy/",
        "example/example-access-controlled-models/",
        "example/example-access-controlled-models/{pk}/",
    ],
)
def test_options_parity(path):
    assert_same(both(None, "OPTIONS", path.format(pk=1)))


# The anonymous user (DRF: NotAuthenticated, 401, whenever a permission denies)


def make_example(context=""):
    return ExampleAccessControlledModel.objects.create(name="x", rbac_context=context)


def test_anonymous_denied_is_401_in_both():
    # The unauthenticated policy grants GET and POST on the example in "", no list.
    exchange = assert_same(
        both(None, "GET", "example/example-access-controlled-models/")
    )
    assert exchange.status == 401
    assert exchange.body["code"] == "not_authenticated"

    exchange = assert_same(
        both(
            None,
            "DELETE",
            "example/example-access-controlled-models/{pk}/",
            setup=lambda: {"pk": make_example().pk},
            headers={"If-Match": "*"},
        )
    )
    assert exchange.status == 401


def test_anonymous_past_the_gate_reads_and_creates_in_both():
    exchange = assert_same(
        both(
            None,
            "GET",
            "example/example-access-controlled-models/{pk}/",
            setup=lambda: {"pk": make_example("B").pk},
        )
    )
    assert exchange.status == 404

    shown = []
    for front_end in FRONT_ENDS:
        obj = make_example()
        exchange = call(
            front_end,
            None,
            "GET",
            f"example/example-access-controlled-models/{obj.pk}/",
        )
        assert exchange.status == 200, exchange
        shown.append(exchange.body["name"])
    assert shown == ["x", "x"]

    for front_end in FRONT_ENDS:
        exchange = call(
            front_end,
            None,
            "POST",
            "example/example-access-controlled-models/",
            json={"name": front_end},
        )
        assert exchange.status == 201, exchange
    assert ExampleAccessControlledModel.objects.filter(rbac_context="").count() == 4


# The worked example: crud_router's generated PATCH schema and explicit validators


def test_worked_example_patch_and_validators(user):
    grant(user, {m: [EXAMPLE, f"{EXAMPLE}/list"] for m in EDIT}, "A")

    exchange = assert_same(
        both(
            user,
            "PATCH",
            "example/example-access-controlled-models/{pk}/",
            setup=lambda: {"pk": make_example("A").pk},
            json={"name": ""},
            headers={"If-Match": "*"},
        )
    )
    assert exchange.body["errors"] == {
        "name": [{"code": "blank", "message": "This field may not be blank."}]
    }

    for front_end in FRONT_ENDS:
        obj = make_example("A")
        exchange = call(
            front_end,
            user,
            "PATCH",
            f"example/example-access-controlled-models/{obj.pk}/",
            json={"name": "renamed"},
            headers={"If-Match": "*"},
        )
        obj.refresh_from_db()
        assert exchange.status == 200, exchange
        assert obj.name == "renamed"
        assert exchange.headers["ETag"] == quote_etag(example_etag(obj))


def test_role_assignment_list_parity(user):
    grant(user, {"http.GET": [RA, f"{RA}/list"]}, "A")
    role = make_role({}, "A")
    assign(user, role, "A")
    assign(user, role, "B")

    exchange = assert_same(both(user, "GET", "scoped-rbac/role-assignments/"))

    assert exchange.status == 200
    # The granting assignment and the one in "A"; not the one in "B".
    assert exchange.body["count"] == 2


def test_openapi_documents_the_bodies_the_handlers_validate():
    from .urls import ninja_api

    paths = ninja_api.get_openapi_schema()["paths"]

    roles = paths["/ninja/scoped-rbac/roles/"]
    body = roles["post"]["requestBody"]["content"]["application/json"]["schema"]
    assert body["required"] == ["definition"]
    assert set(body["properties"]) == {"rbac_context", "definition"}
    assert body["properties"]["rbac_context"]["maxLength"] == 2048
    patch = paths["/ninja/scoped-rbac/roles/{pk}/"]["patch"]["requestBody"]
    patch_schema = patch["content"]["application/json"]["schema"]
    assert "required" not in patch_schema
    assert "default" not in patch_schema["properties"]["definition"]
    ra = paths["/ninja/scoped-rbac/role-assignments/"]["post"]["requestBody"]
    ra_schema = ra["content"]["application/json"]["schema"]
    assert ra_schema["properties"]["role"]["format"] == "iri-reference"
    # The generated PATCH schema of the worked example: every field optional.
    example = paths["/ninja/example/example-access-controlled-models/{pk}/"]
    example_patch = example["patch"]["requestBody"]["content"]["application/json"]
    assert "required" not in example_patch["schema"]


def test_partial_schema_keeps_the_field_validation():
    from scoped_rbac.ninja import partial_schema
    from scoped_rbac.ninja.schemas import RoleAssignmentIn

    patch = partial_schema(RoleAssignmentIn)

    assert patch.model_validate({}).model_dump(exclude_unset=True) == {}
    with pytest.raises(Exception) as raised:
        patch.model_validate({"rbac_context": None})
    assert raised.value.errors()[0]["type"] == "scoped_rbac"


def test_every_generated_drf_schema_can_be_served():
    generated = {
        iri: by_front_end["drf"]
        for iri, by_front_end in semantic._generated_schemas.items()
        if "drf" in by_front_end
    }

    assert generated
    for iri, schema in generated.items():
        assert schema()["type"] == "object", iri


# Fix round 1: CSRF (P3-12), JSON-only bodies (P3-13)

CSRF_SECRET = "a" * 32


def csrf_client(user, *, token):
    c = Client(enforce_csrf_checks=True)
    c.force_login(user)
    headers = {}
    if token:
        c.cookies["csrftoken"] = CSRF_SECRET
        headers["X-CSRFToken"] = CSRF_SECRET
    return c, headers


def csrf_send(user, method, path, body, *, token, content_type="application/json"):
    responses = []
    for front_end in FRONT_ENDS:
        c, headers = csrf_client(user, token=token)
        responses.append(
            c.generic(
                method,
                MOUNTS[front_end] + path,
                data=body,
                content_type=content_type,
                headers=headers,
            )
        )
    return responses


def assert_same_responses(responses):
    drf, ninja = responses
    assert drf.status_code == ninja.status_code, (drf.content, ninja.content)
    assert json.loads(drf.content) == json.loads(ninja.content)
    for header in ("Content-Type", "Link", "Allow"):
        assert drf.headers.get(header) == ninja.headers.get(header), header
    return drf


ALL_GRANTING = json.dumps({"rbac_context": "Z", "definition": {"*": {"*": ["*"]}}})


@pytest.mark.parametrize("content_type", ["application/json", "text/plain"])
def test_a_session_write_without_csrf_token_is_403_in_both(
    django_user_model, content_type
):
    root = django_user_model.objects.create(username="root", is_superuser=True)

    drf = assert_same_responses(
        csrf_send(
            root,
            "POST",
            "scoped-rbac/roles/",
            ALL_GRANTING,
            token=False,
            content_type=content_type,
        )
    )

    assert drf.status_code == 403
    body = drf.json()
    assert body["code"] == "permission_denied"
    assert body["detail"].startswith("CSRF Failed: ")
    assert not Role.objects.filter(rbac_context="Z").exists()


def test_a_session_write_with_csrf_token_passes_in_both(django_user_model):
    root = django_user_model.objects.create(username="root", is_superuser=True)

    responses = csrf_send(root, "POST", "scoped-rbac/roles/", ALL_GRANTING, token=True)

    assert [r.status_code for r in responses] == [201, 201]


def test_csrf_precedes_the_405_in_both(django_user_model):
    root = django_user_model.objects.create(username="root", is_superuser=True)

    drf = assert_same_responses(
        csrf_send(root, "PATCH", "scoped-rbac/roles/", "{}", token=False)
    )
    assert drf.status_code == 403

    drf = assert_same_responses(
        csrf_send(root, "PATCH", "scoped-rbac/roles/", "{}", token=True)
    )
    assert drf.status_code == 405


def test_an_anonymous_write_needs_no_csrf_token_in_both():
    # As DRF's SessionAuthentication: no authenticated user, no CSRF check; the
    # unauthenticated policy grants POST on the example in "".
    responses = []
    for front_end in FRONT_ENDS:
        c = Client(enforce_csrf_checks=True)
        responses.append(
            c.post(
                MOUNTS[front_end] + "example/example-access-controlled-models/",
                data=json.dumps({"name": "x"}),
                content_type="application/json",
            )
        )
    assert [r.status_code for r in responses] == [201, 201]


NOT_JSON = [
    ("text/plain", ALL_GRANTING),
    ("application/octet-stream", ALL_GRANTING),
    ("text/plain; charset=utf-8", ALL_GRANTING),
    ("application/x-www-form-urlencoded", "rbac_context=Z&definition=x"),
    ("application/merge-patch+json", ALL_GRANTING),
]


@pytest.mark.parametrize("content_type, body", NOT_JSON)
def test_a_body_that_is_not_json_is_415_in_both(django_user_model, content_type, body):
    root = django_user_model.objects.create(username="root", is_superuser=True)

    drf = assert_same_responses(
        csrf_send(
            root,
            "POST",
            "scoped-rbac/roles/",
            body,
            token=True,
            content_type=content_type,
        )
    )

    assert drf.status_code == 415
    assert drf.json() == {
        "type": "about:blank",
        "title": "Unsupported Media Type",
        "status": 415,
        "detail": f'Unsupported media type "{content_type}" in request.',
        "code": "unsupported_media_type",
    }
    assert not Role.objects.filter(rbac_context="Z").exists()


def test_a_multipart_body_is_415_in_both(django_user_model):
    root = django_user_model.objects.create(username="root", is_superuser=True)
    responses = [
        client(root).post(
            MOUNTS[front_end] + "scoped-rbac/roles/",
            {"rbac_context": "Z", "definition": "x"},
        )
        for front_end in FRONT_ENDS
    ]

    drf = assert_same_responses(responses)
    assert drf.status_code == 415
    assert drf.json()["code"] == "unsupported_media_type"


def test_an_empty_body_of_any_type_is_no_body_in_both(django_user_model):
    # DRF parses no empty body, whatever its type: the serializer's 400 follows.
    root = django_user_model.objects.create(username="root", is_superuser=True)

    drf = assert_same_responses(
        csrf_send(
            root,
            "POST",
            "scoped-rbac/roles/",
            "",
            token=True,
            content_type="text/plain",
        )
    )

    assert drf.status_code == 400
    assert set(drf.json()["errors"]) == {"definition"}


def test_415_order_matches_drf(editor):
    # PUT reads the body for the request-level check: 415 before the lookup.
    # PATCH reads it in the update: a hidden object is 404 first, a visible one
    # (with its precondition) 415.
    hidden = make_role({}, "B")
    visible = make_role({}, "A")
    cases = [
        ("PUT", hidden, 415),
        ("PATCH", hidden, 404),
        ("PATCH", visible, 415),
    ]
    for method, role, status in cases:
        responses = []
        for front_end in FRONT_ENDS:
            responses.append(
                client(editor).generic(
                    method,
                    f"{MOUNTS[front_end]}scoped-rbac/roles/{role.pk}/",
                    data=ALL_GRANTING,
                    content_type="text/plain",
                    headers={"If-Match": "*"},
                )
            )
        drf = assert_same_responses(responses)
        assert drf.status_code == status, (method, role.rbac_context)


# Fix round 1: OpenAPI and the patch schema (minors 4 and 5)


def test_generated_patch_schema_documents_no_null_default():
    from scoped_rbac.ninja import partial_schema

    from .worked_example import ExampleIn

    properties = partial_schema(ExampleIn).model_json_schema()["properties"]

    assert all("default" not in prop for prop in properties.values())


def test_openapi_documents_the_problem_responses():
    from .urls import ninja_api

    paths = ninja_api.get_openapi_schema()["paths"]
    item = paths["/ninja/scoped-rbac/roles/{pk}/"]
    expected = {
        "get": {"403", "404"},
        "put": {"400", "403", "404", "412", "415", "428"},
        "patch": {"400", "403", "404", "412", "415", "428"},
        "delete": {"403", "404", "412", "428"},
    }
    for method, statuses in expected.items():
        responses = item[method]["responses"]
        for status in statuses:
            content = responses[status]["content"]
            assert "application/problem+json" in content, (method, status)
    create = paths["/ninja/scoped-rbac/roles/"]["post"]["responses"]
    for status in ("400", "403", "415"):
        assert "application/problem+json" in create[status]["content"], status


def test_install_error_handlers_after_urls_were_read_raises():
    from django.core.exceptions import ImproperlyConfigured
    from ninja import NinjaAPI

    from scoped_rbac.ninja import install_error_handlers

    late = NinjaAPI(urls_namespace="test-ninja-crud-late")
    late.urls  # noqa: B018

    with pytest.raises(ImproperlyConfigured):
        install_error_handlers(late)


@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_put_without_content_length_is_authorized_as_the_body_it_saves(
    editor, front_end
):
    # A body without Content-Length (e.g. chunked) is no body to DRF, whose
    # request.data (and so IsAuthorized) is then {}: ninja authorizes and
    # validates the same {}, not the raw content. A PUT writing no context
    # keeps the role's (A, where the editor may PUT), so {} is then validated:
    # the same 400 on both, nothing saved.
    from django.test import RequestFactory
    from django.urls import resolve

    role = make_role({"n": 1}, "A")
    path_ = f"{MOUNTS[front_end]}scoped-rbac/roles/{role.pk}/"
    request = RequestFactory().put(
        path_,
        data=json.dumps({"rbac_context": "A", "definition": {"n": 2}}),
        content_type="application/json",
        headers=if_match(role),
    )
    del request.META["CONTENT_LENGTH"]
    request.user = editor
    request._dont_enforce_csrf_checks = True
    match = resolve(path_)

    response = match.func(request, *match.args, **match.kwargs)
    if hasattr(response, "render"):
        response.render()

    assert response.status_code == 400, response.content
    assert json.loads(response.content)["errors"] == {
        "definition": [{"code": "required", "message": "This field is required."}]
    }
    role.refresh_from_db()
    assert role.definition == {"n": 1}


# A Role definition that is not a policy (it would 500 every request of its
# holders): the same 400 on both front ends.

NOT_A_POLICY = [
    {"http.GET": 5},
    {"http.GET": [5]},
    {"http.GET": {ROLE: [5]}},
    {"http.GET": {ROLE: [{"condition": "rbac_context == 'A'"}]}},
    {"http.GET": {ROLE: None}},
    {"a": {"b": [1, None]}},
    # Conditions that cannot be evaluated: CEL that does not compile, a CEL
    # expression that is not a string, an operator that is not registered.
    {"http.GET": {ROLE: {"condition": "name =="}}},
    {"http.GET": [{ROLE: "rbac_context =="}]},
    {"http.GET": {ROLE: {"condition": 5}}},
    {"condition": {"x": 1}},
    {"http.GET": {ROLE: {"condition": {"operator": "no_such_operator"}}}},
    {"condition": {"operator": 5}},
    {"http.GET": {ROLE: [{"operator": "no_such_operator"}]}},
]
INVALID_DEFINITION = problems.validation_problem(
    {"definition": [("invalid", "Not a valid policy definition.")]}
)


@pytest.mark.parametrize("definition", NOT_A_POLICY)
@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH"])
@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_a_definition_that_is_not_a_policy_is_rejected(
    editor, front_end, method, definition
):
    role = make_role({"n": 1}, "A")
    roles = Role.objects.count()
    path_ = "scoped-rbac/roles/"
    headers = {}
    if method != "POST":
        path_ += f"{role.pk}/"
        headers = if_match(role)

    exchange = call(
        front_end,
        editor,
        method,
        path_,
        json={"rbac_context": "A", "definition": definition},
        headers=headers,
    )

    assert exchange.status == 400, exchange
    assert exchange.body == INVALID_DEFINITION
    assert Role.objects.count() == roles
    role.refresh_from_db()
    assert role.definition == {"n": 1}


@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_a_holder_of_an_invalid_role_keeps_the_valid_grants(user, front_end, caplog):
    # A Role saved before definitions were validated: its grants are skipped
    # (fail closed) and logged, the user's other grants are kept, no 500.
    bad = grant(user, {"http.GET": 5}, "A")
    grant(user, {"http.GET": [ROLE]}, "B")

    with caplog.at_level("WARNING", logger="scoped_rbac.access"):
        exchange = call(front_end, user, "GET", "scoped-rbac/user-rbac-policy/")

    assert exchange.status == 200, exchange
    granted = {"http.GET": {ROLE: True}}
    assert exchange.body == {"B": granted, SOME_CONTEXT: granted}
    assert any(
        record.levelname in ("WARNING", "ERROR") and str(bad.pk) in record.getMessage()
        for record in caplog.records
    ), caplog.records


# The limit on the objects a conditional list grant is evaluated on.

TOO_LARGE = problems.problem(
    400,
    code="conditional_list_too_large",
    detail=(
        "This list needs checking object by object on more objects than the "
        "configured limit; narrow it or ask for an unconditional grant."
    ),
)


@pytest.mark.parametrize("context", ["A", "*"], ids=["conditional", "anywhere"])
@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_a_conditional_list_over_the_limit_is_a_400(
    user, monkeypatch, front_end, context
):
    from scoped_rbac import conf

    sources = conf.scoped_rbac_settings().sources
    monkeypatch.setattr(
        conf,
        "RESOLVED_SETTINGS",
        conf.Settings([*sources, {"CONDITIONAL_LIST_MAX_ROWS": 3}]),
    )
    condition = {"condition": "name.startsWith('keep')"}
    grant(user, {"http.GET": {f"{EXAMPLE}/list": condition}}, context)
    for name in ("keep-1", "drop", "keep-2"):
        ExampleAccessControlledModel.objects.create(name=name, rbac_context="A")
    path_ = "example/example-access-controlled-models/"

    under = call(front_end, user, "GET", path_)

    assert under.status == 200, under
    assert [item["content"]["name"] for item in under.body["content"]] == [
        "keep-1",
        "keep-2",
    ]

    ExampleAccessControlledModel.objects.create(name="keep-3", rbac_context="A")
    over = call(front_end, user, "GET", path_)

    assert over.status == 400, over
    assert over.headers["Content-Type"] == problems.PROBLEM_JSON
    assert over.body == TOO_LARGE


VALID_CONDITIONS = [
    {"http.GET": {ROLE: {"condition": "name == 'x'"}}},
    {"http.GET": [{ROLE: "rbac_context == 'A'"}]},
    {"http.GET": {ROLE: {"condition": {"operator": "istrue"}}}},
    {"http.GET": {ROLE: [{"operator": "a_at_least", "n": 1}]}},
]


@pytest.mark.parametrize("definition", VALID_CONDITIONS)
@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_a_definition_with_evaluable_conditions_is_accepted(
    editor, front_end, definition
):
    exchange = call(
        front_end,
        editor,
        "POST",
        "scoped-rbac/roles/",
        json={"rbac_context": "A", "definition": definition},
    )

    assert exchange.status == 201, exchange


@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_a_holder_of_a_stored_role_with_invalid_cel_keeps_the_valid_grants(
    user, front_end, caplog
):
    # Stored before conditions were validated: evaluating its condition would
    # raise. Its grants are skipped (logged); the valid role's are kept.
    bad = grant(user, {"http.GET": {ROLE: {"condition": "rbac_context =="}}}, "A")
    grant(user, {"http.GET": [ROLE]}, "B")
    in_a, in_b = make_role({}, "A"), make_role({}, "B")

    with caplog.at_level("WARNING", logger="scoped_rbac.access"):
        hidden = call(front_end, user, "GET", f"scoped-rbac/roles/{in_a.pk}/")
        readable = call(front_end, user, "GET", f"scoped-rbac/roles/{in_b.pk}/")
        policy = call(front_end, user, "GET", "scoped-rbac/user-rbac-policy/")

    assert hidden.status == 404, hidden
    assert readable.status == 200, readable
    granted = {"http.GET": {ROLE: True}}
    assert policy.body == {"B": granted, SOME_CONTEXT: granted}
    assert any(str(bad.pk) in record.getMessage() for record in caplog.records)


class ThingIn(Schema):
    name: str
    rbac_context: str


class ThingOut(Schema):
    id: int
    name: str
    rbac_context: str


@pytest.mark.django_db
def test_a_crud_router_list_works_through_ninjas_test_client(clean_registry, user):
    # ninja's TestClient(router) serves the router through an API of its own,
    # without install_error_handlers: the list still checks, then lists.
    from ninja.testing import TestClient

    grant(user, {"http.GET": [f"{EXAMPLE}/list"]}, "A")
    ExampleAccessControlledModel.objects.create(name="a", rbac_context="A")
    ExampleAccessControlledModel.objects.create(name="z", rbac_context="Z")
    router = crud_router(
        model=ExampleAccessControlledModel,
        iri=EXAMPLE,
        schema_in=ThingIn,
        schema_out=ThingOut,
        url_name="exampleaccesscontrolledmodel-detail",
    )

    response = TestClient(router).get("/?page_size=5", user=user)

    assert response.status_code == 200, response.content
    body = response.json()
    assert [entry["content"]["name"] for entry in body["content"]] == ["a"]


@pytest.mark.django_db
def test_a_crud_router_list_filters_its_rows_once(user, monkeypatch):
    # The list's before (list_check) filters; the handler lists that result.
    from scoped_rbac import access

    grant(
        user, {"http.GET": {f"{ROLE}/list": {"condition": "rbac_context == 'A'"}}}, "A"
    )
    make_role({}, "A")
    calls = []
    filter_authorized = access.filter_authorized

    def counting(*args, **kwargs):
        calls.append(args)
        return filter_authorized(*args, **kwargs)

    monkeypatch.setattr(access, "filter_authorized", counting)
    c = Client()
    c.force_login(user)

    response = c.get(ROLES)

    assert response.status_code == 200, response.content
    assert response.json()["count"] == 1
    assert len(calls) == 1


_BODY_EVALUATIONS = []


def _counting_operator(resource, configuration):
    if isinstance(resource, dict) and "name" in resource:
        _BODY_EVALUATIONS.append(resource)
    return True


@pytest.mark.parametrize("method", ["POST", "PUT"])
def test_a_crud_write_evaluates_its_body_condition_once(user, monkeypatch, method):
    # item_check's before, then rbac_load or the create's authorize_write, make
    # the identical request-level check (same permission, contexts and body):
    # the condition is evaluated once.
    from scoped_rbac import conf

    from .semantic.exchanges import call

    sources = conf.scoped_rbac_settings().sources
    monkeypatch.setattr(
        conf,
        "RESOLVED_SETTINGS",
        conf.Settings([*sources, {"OPERATORS": {"counting": _counting_operator}}]),
    )
    _BODY_EVALUATIONS.clear()
    counting = {"condition": {"operator": "counting"}}
    grant(user, {f"http.{m}": {EXAMPLE: counting} for m in ("POST", "PUT")}, "A")
    grant(user, {"http.GET": [EXAMPLE]}, "A")
    target = ExampleAccessControlledModel.objects.create(name="a", rbac_context="A")
    path = "example/example-access-controlled-models/"
    if method == "PUT":
        path += f"{target.pk}/"

    exchange = call(
        "ninja",
        user,
        method,
        path,
        json={"name": "b", "rbac_context": "A"},
        headers={"If-Match": "*"},
    )

    assert exchange.status in (200, 201), exchange
    assert len(_BODY_EVALUATIONS) == 1


@pytest.mark.parametrize("front_end", ["drf", "ninja"])
@pytest.mark.parametrize("csrf", [True, False])
@pytest.mark.django_db
def test_an_inactive_session_user_is_anonymous(user, settings, front_end, csrf):
    # With AllowAllUsersModelBackend the session keeps an inactive user: DRF's
    # SessionAuthentication treats it as anonymous, and so does ninja (no
    # grants, no CSRF exemption): never authorized.
    settings.AUTHENTICATION_BACKENDS = [
        "django.contrib.auth.backends.AllowAllUsersModelBackend"
    ]
    grant(user, {"http.POST": [EXAMPLE]}, "A")
    user.is_active = False
    user.save()
    session = Client(enforce_csrf_checks=csrf)
    session.force_login(user)

    exchange = call(
        front_end,
        None,
        "POST",
        "example/example-access-controlled-models/",
        json={"name": "x", "rbac_context": "A"},
        client=session,
    )

    assert exchange.status == 401, exchange
    assert not ExampleAccessControlledModel.objects.filter(name="x").exists()


@pytest.mark.django_db
def test_an_inactive_user_from_the_ninja_user_hook_is_anonymous(user, monkeypatch):
    # Every user resolve_user yields is anonymous when inactive, as DRF has
    # an inactive session user (test_an_inactive_session_user_is_anonymous).
    from scoped_rbac import conf

    grant(user, {"http.POST": [EXAMPLE]}, "A")
    user.is_active = False
    user.save()
    monkeypatch.setattr(
        conf, "RESOLVED_SETTINGS", conf.Settings([{"NINJA_USER": lambda r: user}])
    )

    exchange = call(
        "ninja",
        None,
        "POST",
        "example/example-access-controlled-models/",
        json={"name": "x", "rbac_context": "A"},
    )

    assert exchange.status == 401, exchange
    assert not ExampleAccessControlledModel.objects.filter(name="x").exists()
