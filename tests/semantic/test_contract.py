"""
The Semantic HTTP 0.1 contract, written once as HTTP exchanges and run against
each front end's mount (design section 6).
"""

import pytest
from django.utils.http import http_date, quote_etag

from scoped_rbac import access
from scoped_rbac.models import Role

from ..helpers import PERMISSION_DENIED, RA, ROLE, assign, grant, make_role, user_link
from .exchanges import HSR_LINK, call, hsr_get, split_links

FRONT_ENDS = ["drf", "ninja"]

SEMANTIC = "http://testserver/api/semantic"
PROBLEM_SCHEMA = "https://w3id.org/semantic-http/0.1/problem-details.schema.json"
PROBLEM_CONTEXT = "https://w3id.org/semantic-http/0.1/problem-details.context.jsonld"
HSR_SCHEMA = "https://w3id.org/semantic-http/0.1/http-schema-resource.schema.json"
HSR_CONTEXT = "https://w3id.org/semantic-http/0.1/http-schema-resource.context.jsonld"
CONTEXT_REL = "http://www.w3.org/ns/json-ld#context"


def links(schema, context):
    """The normalized Link value of a schema and a context link, with the HSR
    link."""
    return ", ".join(
        sorted(
            [
                f'<{schema}>; rel="describedby"; type="application/schema+json"',
                f'<{context}>; rel="{CONTEXT_REL}"; type="application/ld+json"',
                HSR_LINK,
            ]
        )
    )


def doc_links(iri):
    return links(f"{SEMANTIC}/schemas/{iri}.json", f"{SEMANTIC}/contexts/{iri}.jsonld")


PROBLEM_LINKS = links(PROBLEM_SCHEMA, PROBLEM_CONTEXT)
PROBLEM_JSON = "application/problem+json"


def role_url(role):
    return f"http://testserver{{mount}}scoped-rbac/roles/{role.pk}/"


def role_body(role):
    return {
        "url": role_url(role),
        "rbac_context": role.rbac_context,
        "definition": role.definition,
    }


def validators(obj):
    return {
        "ETag": quote_etag(obj.etag),
        "Last-Modified": http_date(obj.modified_at.timestamp()),
    }


def if_match(obj):
    return {"If-Match": quote_etag(obj.etag)}


def problem(status, title, code, detail=None, **extensions):
    return {
        "type": "about:blank",
        "title": title,
        "status": status,
        "detail": detail or title,
        "code": code,
        **extensions,
    }


def assert_problem(exchange, status, title, code, detail=None, **extensions):
    assert exchange.status == status, exchange
    assert exchange.headers["Content-Type"] == PROBLEM_JSON
    assert exchange.headers["Link"] == PROBLEM_LINKS
    assert "ETag" not in exchange.headers
    assert "Last-Modified" not in exchange.headers
    assert exchange.body == problem(status, title, code, detail, **extensions)


@pytest.fixture
def reader(user):
    """`user` may read Roles (items and the list) in "A"."""
    grant(user, {"http.GET": [ROLE, f"{ROLE}/list"]}, "A")
    return user


@pytest.fixture
def editor(user):
    """`user` may read, create, replace, patch and delete Roles in "A"."""
    methods = ["http.GET", "http.POST", "http.PUT", "http.PATCH", "http.DELETE"]
    grant(user, {m: [ROLE, f"{ROLE}/list"] for m in methods}, "A")
    return user


@pytest.fixture
def role_in_a():
    return make_role({"http.GET": ["thing"]}, "A")


@pytest.fixture
def role_in_b():
    return make_role({"http.GET": ["thing"]}, "B")


def missing_pk():
    return (Role.objects.order_by("-pk").values_list("pk", flat=True).first() or 0) + 1


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.django_db
def test_item_get_sends_validators_and_links(front_end, reader, role_in_a):
    exchange = call(front_end, reader, "GET", f"scoped-rbac/roles/{role_in_a.pk}/")

    assert exchange.status == 200, exchange
    assert exchange.headers == {
        **validators(role_in_a),
        "Link": doc_links(ROLE),
        "Content-Type": "application/json",
    }
    assert exchange.body == role_body(role_in_a)


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.django_db
def test_conditional_get_304(front_end, reader, role_in_a):
    for headers in (
        {"If-None-Match": quote_etag(role_in_a.etag)},
        {"If-Modified-Since": http_date(role_in_a.modified_at.timestamp())},
    ):
        exchange = call(
            front_end,
            reader,
            "GET",
            f"scoped-rbac/roles/{role_in_a.pk}/",
            headers=headers,
        )

        assert exchange.status == 304, exchange
        assert exchange.headers == {**validators(role_in_a), "Link": HSR_LINK}
        assert exchange.body is None


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.parametrize("method", ["PUT", "PATCH", "DELETE"])
@pytest.mark.django_db
def test_put_without_precondition_428_problem(front_end, method, editor, role_in_a):
    exchange = call(
        front_end,
        editor,
        method,
        f"scoped-rbac/roles/{role_in_a.pk}/",
        json=None if method == "DELETE" else {"rbac_context": "A", "definition": {}},
    )

    assert_problem(
        exchange,
        428,
        "Precondition Required",
        "precondition_required",
        "This request must be conditional.",
        **{"accepted-precondition-headers": ["If-Match", "If-Unmodified-Since"]},
    )
    role_in_a.refresh_from_db()
    assert role_in_a.definition == {"http.GET": ["thing"]}


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.django_db
def test_put_stale_if_match_412_problem(front_end, editor, role_in_a):
    exchange = call(
        front_end,
        editor,
        "PUT",
        f"scoped-rbac/roles/{role_in_a.pk}/",
        json={"rbac_context": "A", "definition": {}},
        headers={"If-Match": '"stale"'},
    )

    assert_problem(
        exchange,
        412,
        "Precondition Failed",
        "precondition_failed",
        "Precondition failed.",
    )


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.django_db
def test_put_with_if_match_200_fresh_validators(front_end, editor, role_in_a):
    exchange = call(
        front_end,
        editor,
        "PUT",
        f"scoped-rbac/roles/{role_in_a.pk}/",
        json={"rbac_context": "A", "definition": {"http.GET": ["other"]}},
        headers=if_match(role_in_a),
    )

    role_in_a.refresh_from_db()
    assert exchange.status == 200, exchange
    assert exchange.headers == {
        **validators(role_in_a),
        "Link": doc_links(ROLE),
        "Content-Type": "application/json",
    }
    assert exchange.body == role_body(role_in_a)
    assert role_in_a.definition == {"http.GET": ["other"]}


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.django_db
def test_create_201_location_validators_links(front_end, editor):
    exchange = call(
        front_end,
        editor,
        "POST",
        "scoped-rbac/roles/",
        json={"rbac_context": "A", "definition": {"http.GET": ["thing"]}},
    )

    created = Role.objects.get(definition={"http.GET": ["thing"]})
    assert exchange.status == 201, exchange
    assert exchange.headers == {
        **validators(created),
        "Location": role_url(created),
        "Link": doc_links(ROLE),
        "Content-Type": "application/json",
    }
    assert exchange.body == role_body(created)


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.django_db
def test_list_envelope_filtered_and_paged(front_end, reader):
    in_a = [make_role({"n": n}, "A") for n in range(3)]
    make_role({"n": "hidden"}, "B")

    exchange = call(front_end, reader, "GET", "scoped-rbac/roles/?page_size=2")

    base = "http://testserver{mount}scoped-rbac/roles/"
    assert exchange.status == 200, exchange
    # The validators of the whole list the reader sees (#62), not of the page:
    # the same from both front ends, the hidden role in "B" counting for
    # neither, a change to a role they see changing the ETag.
    newest = max(role.modified_at for role in in_a)
    etag = exchange.headers["ETag"]
    assert exchange.headers == {
        "ETag": etag,
        "Last-Modified": http_date(newest.timestamp()),
        "Link": doc_links(f"{ROLE}.list"),
        "Content-Type": "application/json",
    }
    other = "ninja" if front_end == "drf" else "drf"
    path = "scoped-rbac/roles/?page_size=2"
    assert call(other, reader, "GET", path).headers["ETag"] == etag
    make_role({"n": "hidden too"}, "B")
    assert call(front_end, reader, "GET", path).headers["ETag"] == etag
    in_a[2].save()
    assert call(front_end, reader, "GET", path).headers["ETag"] != etag
    item_links = ", ".join(
        [
            f'<{SEMANTIC}/schemas/{ROLE}.json>; rel="describedby"; '
            'type="application/schema+json"',
            f'<{SEMANTIC}/contexts/{ROLE}.jsonld>; rel="{CONTEXT_REL}"; '
            'type="application/ld+json"',
        ]
    )
    assert exchange.body == {
        "count": 3,
        "page_count": 2,
        "first": f"{base}?page=1&page_size=2",
        "previous": None,
        "next": f"{base}?page=2&page_size=2",
        "last": f"{base}?page=2&page_size=2",
        "content": [
            {
                "href": role_url(role),
                "etag": quote_etag(role.etag),
                "last_modified": http_date(role.modified_at.timestamp()),
                "link": item_links,
                "content": role_body(role),
            }
            for role in in_a[:2]
        ],
    }


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.parametrize(
    "query, errors",
    [
        (
            "page=x",
            {"page": [{"code": "invalid", "message": "This value is not valid."}]},
        ),
        (
            "page=0",
            {"page": [{"code": "min_value", "message": "This value is too small."}]},
        ),
        (
            "page_size=0",
            {
                "page_size": [
                    {"code": "min_value", "message": "This value is too small."}
                ]
            },
        ),
        (
            "page_size=1001",
            {
                "page_size": [
                    {"code": "max_value", "message": "This value is too large."}
                ]
            },
        ),
    ],
)
@pytest.mark.django_db
def test_bad_page_parameters_400_validation_problem(front_end, reader, query, errors):
    exchange = call(front_end, reader, "GET", f"scoped-rbac/roles/?{query}")

    assert exchange.status == 400, exchange
    assert exchange.headers["Content-Type"] == PROBLEM_JSON
    assert exchange.headers["Link"] == PROBLEM_LINKS
    assert exchange.body == problem(
        400, "Bad Request", "invalid", "Invalid input.", errors=errors
    )


#: Every method each path serves: what its HTTP Schema Resource describes.
PATH_METHODS = {
    "scoped-rbac/roles/{pk}/": {"get", "put", "patch", "delete", "head", "options"},
    "scoped-rbac/roles/": {"get", "post", "head", "options"},
    "scoped-rbac/role-assignments/": {"get", "post", "head", "options"},
    "scoped-rbac/user-rbac-policy/": {"get", "head", "options"},
}

#: What ``Allow`` lists for each requester (scrudful 0.10: the methods *this*
#: requester may use), by path. Every user may read their own policy.
ALLOWED = {
    "anonymous": {
        "scoped-rbac/roles/{pk}/": {"options"},
        "scoped-rbac/roles/": {"options"},
        "scoped-rbac/role-assignments/": {"options"},
        "scoped-rbac/user-rbac-policy/": {"get", "head", "options"},
    },
    "reader": {
        "scoped-rbac/roles/{pk}/": {"get", "head", "options"},
        "scoped-rbac/roles/": {"get", "head", "options"},
        "scoped-rbac/role-assignments/": {"options"},
        "scoped-rbac/user-rbac-policy/": {"get", "head", "options"},
    },
    # A create is allowed in some context: OPTIONS has no body to name it.
    "editor": {
        "scoped-rbac/roles/{pk}/": PATH_METHODS["scoped-rbac/roles/{pk}/"],
        "scoped-rbac/roles/": {"get", "post", "head", "options"},
        "scoped-rbac/role-assignments/": {"options"},
        "scoped-rbac/user-rbac-policy/": {"get", "head", "options"},
    },
}
ALLOWED["no grants"] = ALLOWED["anonymous"]

#: The Links of the HTTP Schema Resource itself (no HSR link of its own).
HSR_DOCUMENT_LINKS = ", ".join(
    sorted(
        [
            f'<{HSR_SCHEMA}>; rel="describedby"; type="application/schema+json"',
            f'<{HSR_CONTEXT}>; rel="{CONTEXT_REL}"; type="application/ld+json"',
        ]
    )
)


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.parametrize("path", sorted(PATH_METHODS))
@pytest.mark.parametrize("who", sorted(ALLOWED))
@pytest.mark.django_db
def test_options_204_links_the_hsr_and_allows_what_the_requester_may(
    front_end, request, user, role_in_a, path, who
):
    if who in ("reader", "editor"):
        request.getfixturevalue(who)
    account = None if who == "anonymous" else user
    exchange = call(front_end, account, "OPTIONS", path.format(pk=role_in_a.pk))

    assert exchange.status == 204, exchange
    assert "Content-Type" not in exchange.headers
    assert exchange.body is None
    assert exchange.headers["Link"] == HSR_LINK
    allow = {method.strip().lower() for method in exchange.headers["Allow"].split(",")}
    assert allow == ALLOWED[who][path]


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.django_db
def test_allow_lists_a_write_whose_grant_is_conditional_on_the_body(
    front_end, user, role_in_a
):
    # A write's conditions read its body, which OPTIONS doesn't have: the
    # method is allowed (the write itself is still checked against its body).
    condition = {"condition": "rbac_context == 'A'"}
    grant(
        user,
        {
            "http.GET": [ROLE, f"{ROLE}/list"],
            "http.POST": {ROLE: condition},
            "http.PUT": {ROLE: condition},
        },
        "A",
    )

    def allow(path):
        exchange = call(front_end, user, "OPTIONS", path)
        assert exchange.status == 204, exchange
        return {m.strip().lower() for m in exchange.headers["Allow"].split(",")}

    assert allow("scoped-rbac/roles/") == {"get", "post", "head", "options"}
    assert allow(f"scoped-rbac/roles/{role_in_a.pk}/") == {
        "get",
        "put",
        "head",
        "options",
    }


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.parametrize("path", sorted(PATH_METHODS))
@pytest.mark.django_db
def test_hsr_describes_every_method_for_everyone(front_end, role_in_a, path):
    exchange = hsr_get(front_end, path.format(pk=role_in_a.pk))

    assert exchange.status == 200, exchange
    assert exchange.headers["Content-Type"] == "application/json"
    assert exchange.headers["Link"] == HSR_DOCUMENT_LINKS
    assert "ETag" in exchange.headers
    assert set(exchange.body) == PATH_METHODS[path]


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.django_db
def test_options_of_hidden_is_the_404_of_missing(front_end, editor, role_in_b):
    hidden = call(front_end, editor, "OPTIONS", f"scoped-rbac/roles/{role_in_b.pk}/")
    missing = call(front_end, editor, "OPTIONS", f"scoped-rbac/roles/{missing_pk()}/")

    assert_problem(hidden, 404, "Not Found", "not_found", "Not found.")
    assert hidden == missing


def _allow(exchange):
    assert exchange.status == 204, exchange
    return {m.strip().lower() for m in exchange.headers["Allow"].split(",")}


WRITES = ("http.PUT", "http.PATCH", "http.DELETE")


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.django_db
def test_options_of_a_write_only_grantee(front_end, user, role_in_a, role_in_b):
    # No read grant: an object they may not read is the 404 of a missing one,
    # as their PUT would be, once a method passes its request-level check.
    grant(user, {m: [ROLE] for m in WRITES}, "A")

    own = call(front_end, user, "OPTIONS", f"scoped-rbac/roles/{role_in_a.pk}/")
    hidden = call(front_end, user, "OPTIONS", f"scoped-rbac/roles/{role_in_b.pk}/")
    missing = call(front_end, user, "OPTIONS", f"scoped-rbac/roles/{missing_pk()}/")
    listed = call(front_end, user, "OPTIONS", "scoped-rbac/roles/")

    assert _allow(own) == {"put", "patch", "delete", "options"}
    assert_problem(hidden, 404, "Not Found", "not_found", "Not found.")
    assert hidden == missing
    assert _allow(listed) == {"options"}


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.django_db
def test_options_of_a_reader_who_writes_elsewhere(front_end, user, role_in_a):
    # Reads in "A", writes in "B": each write's object check refuses the role
    # in "A" (readable, so a refusal, not a 404).
    grant(user, {"http.GET": [ROLE, f"{ROLE}/list"]}, "A")
    grant(user, {m: [ROLE] for m in WRITES}, "B")

    got = call(front_end, user, "OPTIONS", f"scoped-rbac/roles/{role_in_a.pk}/")

    assert _allow(got) == {"get", "head", "options"}


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.django_db
def test_options_of_a_session_without_a_csrf_token(front_end, editor, role_in_a):
    # OPTIONS is safe: no CSRF check, so the writes the editor may make are
    # listed, as with a token.
    from django.test import Client

    from .exchanges import MOUNTS

    client = Client(enforce_csrf_checks=True)
    client.force_login(editor)
    got = client.options(f"{MOUNTS[front_end]}scoped-rbac/roles/{role_in_a.pk}/")

    assert got.status_code == 204
    assert {m.strip().lower() for m in got["Allow"].split(",")} == PATH_METHODS[
        "scoped-rbac/roles/{pk}/"
    ]


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.django_db
def test_options_leaves_out_a_conditional_only_patch_or_delete(
    front_end, user, role_in_a
):
    # A grant only conditional is refused at the request level of a detail
    # request (403, before the object is read), so PATCH and DELETE are left
    # out of Allow, the condition true of the role or not: as their requests
    # answer. (A PUT's or POST's conditions read the body: listed.)
    grant(
        user,
        {
            "http.GET": [ROLE, f"{ROLE}/list"],
            "http.PATCH": {ROLE: {"condition": "rbac_context == 'Z'"}},
            "http.DELETE": {ROLE: {"condition": "rbac_context == 'A'"}},
        },
        "A",
    )
    path = f"scoped-rbac/roles/{role_in_a.pk}/"

    got = call(front_end, user, "OPTIONS", path)
    deleted = call(front_end, user, "DELETE", path, headers=if_match(role_in_a))

    assert _allow(got) == {"get", "head", "options"}
    assert deleted.status == 403, deleted


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.django_db
def test_the_hsr_route_answers_other_methods_405(front_end, user, role_in_a):
    # Public: no authentication, CSRF check or throttle, as scrudful serves it.
    from django.test import Client

    from .exchanges import MOUNTS, hsr_target

    path = f"{MOUNTS[front_end]}scoped-rbac/roles/{role_in_a.pk}/"
    target = hsr_target(Client().options(path)["Link"])
    client = Client(enforce_csrf_checks=True)
    client.force_login(user)

    for method in ("POST", "PUT", "DELETE"):
        got = client.generic(method, target)
        assert got.status_code == 405, (method, got.content)
        assert got["Allow"] == "GET, HEAD"


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.django_db
def test_hsr_describes_the_problem_responses(front_end, role_in_a):
    exchange = hsr_get(front_end, f"scoped-rbac/roles/{role_in_a.pk}/")

    put = exchange.body["put"]["responses"]
    for status in ("400", "412", "428", "default"):
        assert PROBLEM_JSON in put[status]["content"], status


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.parametrize(
    "method, headers",
    [
        ("GET", {}),
        ("GET", {"If-None-Match": "*"}),
        ("PUT", {"If-Match": "*"}),
        ("PATCH", {"If-Match": "*"}),
        ("DELETE", {"If-Match": "*"}),
    ],
)
@pytest.mark.django_db
def test_hidden_is_404_problem(front_end, editor, role_in_b, method, headers):
    body = None if method in ("GET", "DELETE") else {"rbac_context": "A"}
    hidden = call(
        front_end,
        editor,
        method,
        f"scoped-rbac/roles/{role_in_b.pk}/",
        json=body,
        headers=headers,
    )
    missing = call(
        front_end,
        editor,
        method,
        f"scoped-rbac/roles/{missing_pk()}/",
        json=body,
        headers=headers,
    )

    assert_problem(hidden, 404, "Not Found", "not_found", "Not found.")
    assert hidden == missing


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.django_db
def test_visible_not_permitted_is_403_problem(front_end, user, role_in_a):
    # May read in "A" and delete only in "B": the request passes the view-level
    # check, and the readable object is then refused.
    grant(user, {"http.GET": [ROLE]}, "A")
    grant(user, {"http.DELETE": [ROLE]}, "B")

    exchange = call(
        front_end,
        user,
        "DELETE",
        f"scoped-rbac/roles/{role_in_a.pk}/",
        headers=if_match(role_in_a),
    )

    assert_problem(exchange, 403, "Forbidden", "permission_denied", PERMISSION_DENIED)
    assert Role.objects.filter(pk=role_in_a.pk).exists()


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.django_db
def test_validation_error_400_problem_with_errors(front_end, user, role_in_a):
    grant(user, {"http.POST": [RA]}, "A")

    exchange = call(
        front_end,
        user,
        "POST",
        "scoped-rbac/role-assignments/",
        json={"rbac_context": "A", "role": "http://elsewhere.example/roles/1/"},
    )

    assert exchange.status == 400, exchange
    assert exchange.headers == {
        "Content-Type": PROBLEM_JSON,
        "Link": PROBLEM_LINKS,
    }
    assert exchange.body == problem(
        400,
        "Bad Request",
        "invalid",
        "Invalid input.",
        errors={
            "user": [{"code": "required", "message": "This field is required."}],
            "role": [{"code": "invalid", "message": "Not a role of this API."}],
        },
    )


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.django_db
def test_malformed_body_400_parse_error_problem(front_end, editor):
    from django.test import Client

    from .exchanges import MOUNTS

    client = Client()
    client.force_login(editor)
    response = client.post(
        MOUNTS[front_end] + "scoped-rbac/roles/",
        data="{not json",
        content_type="application/json",
    )

    assert response.status_code == 400
    assert response.headers["Content-Type"] == PROBLEM_JSON
    assert response.json() == problem(400, "Bad Request", "parse_error")


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.django_db
def test_unauthenticated_401_problem(front_end, role_in_a):
    exchange = call(front_end, None, "GET", f"scoped-rbac/roles/{role_in_a.pk}/")

    assert_problem(exchange, 401, "Unauthorized", "not_authenticated")


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.django_db
def test_method_not_allowed_405_problem(front_end, reader):
    exchange = call(front_end, reader, "PATCH", "scoped-rbac/roles/", json={})

    assert_problem(exchange, 405, "Method Not Allowed", "method_not_allowed")
    allow = {method.strip() for method in exchange.headers["Allow"].split(",")}
    assert allow == {"GET", "POST", "HEAD", "OPTIONS"}


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.django_db
def test_reserved_context_400_problem(front_end, django_user_model):
    root = django_user_model.objects.create(username="root", is_superuser=True)

    exchange = call(
        front_end,
        root,
        "POST",
        "scoped-rbac/roles/",
        json={"rbac_context": "__secret", "definition": {}},
    )

    assert_problem(
        exchange,
        400,
        "Bad Request",
        access.ReservedContext.code,
        access.ReservedContext.default_message,
    )
    assert not Role.objects.filter(rbac_context="__secret").exists()


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.django_db
def test_policy_endpoint_links(front_end, reader):
    exchange = call(front_end, reader, "GET", "scoped-rbac/user-rbac-policy/")

    assert exchange.status == 200, exchange
    assert exchange.headers == {
        "Link": doc_links("rbac.Policy"),
        "Content-Type": "application/json",
    }
    assert exchange.body["A"]["http.GET"] == {ROLE: True, f"{ROLE}/list": True}


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.parametrize("precondition", ["If-None-Match", "If-Modified-Since"])
@pytest.mark.django_db
def test_etag_not_computed_before_authorization(
    front_end, reader, role_in_b, precondition
):
    # #14: a hidden object's validators are never used or sent. Computed before
    # authorization, either header would answer 304 with them.
    headers = {
        "If-None-Match": {"If-None-Match": quote_etag(role_in_b.etag)},
        "If-Modified-Since": {"If-Modified-Since": "Fri, 01 Jan 2100 00:00:00 GMT"},
    }[precondition]

    exchange = call(
        front_end,
        reader,
        "GET",
        f"scoped-rbac/roles/{role_in_b.pk}/",
        headers=headers,
    )

    assert_problem(exchange, 404, "Not Found", "not_found", "Not found.")


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.django_db
def test_role_assignment_item_links_and_validators(front_end, user, role_in_a):
    grant(user, {"http.GET": [RA]}, "A")
    assignment = assign(user, role_in_a, "A")

    exchange = call(
        front_end, user, "GET", f"scoped-rbac/role-assignments/{assignment.pk}/"
    )

    assert exchange.status == 200, exchange
    assert exchange.headers == {
        **validators(assignment),
        "Link": doc_links(RA),
        "Content-Type": "application/json",
    }
    assert exchange.body == {
        "url": "http://testserver{mount}scoped-rbac/role-assignments/"
        f"{assignment.pk}/",
        "rbac_context": "A",
        "user": user_link(user),
        "role": role_url(role_in_a),
    }


def test_split_links():
    assert split_links('<a>; rel="x", <b>; rel="y"') == ['<a>; rel="x"', '<b>; rel="y"']


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.django_db
def test_put_into_write_only_context_returns_200_in_both(front_end, user, role_in_a):
    # May PUT in "B" but not read there: the committed write is still a 200, with
    # the validators of the object as saved.
    grant(user, {"http.GET": [ROLE], "http.PUT": [ROLE]}, "A")
    grant(user, {"http.PUT": [ROLE]}, "B")

    exchange = call(
        front_end,
        user,
        "PUT",
        f"scoped-rbac/roles/{role_in_a.pk}/",
        json={"rbac_context": "B", "definition": {}},
        headers=if_match(role_in_a),
    )

    role_in_a.refresh_from_db()
    assert exchange.status == 200, exchange
    assert role_in_a.rbac_context == "B"
    assert exchange.headers == {
        **validators(role_in_a),
        "Link": doc_links(ROLE),
        "Content-Type": "application/json",
    }
    assert exchange.body == role_body(role_in_a)


@pytest.fixture
def anonymous_may(monkeypatch):
    """Let the anonymous user DELETE Roles in "A" and read them in "B"."""
    from scoped_rbac import conf
    from scoped_rbac.policy import policy_from_json

    policy = policy_from_json({"A": {"http.DELETE": [ROLE]}, "B": {"http.GET": [ROLE]}})
    monkeypatch.setattr(
        conf,
        "RESOLVED_SETTINGS",
        conf.Settings([{"POLICY_FOR_UNAUTHENTICATED": policy}]),
    )


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.django_db
def test_anonymous_hidden_is_404_like_missing(front_end, anonymous_may):
    # Past the request-level check (DELETE in "A"), an object in "C" the
    # anonymous user may not read is missing to it, as to anyone (P3-14).
    hidden_role = make_role({}, "C")
    hidden = call(
        front_end,
        None,
        "DELETE",
        f"scoped-rbac/roles/{hidden_role.pk}/",
        headers={"If-Match": "*"},
    )
    missing = call(
        front_end,
        None,
        "DELETE",
        f"scoped-rbac/roles/{missing_pk()}/",
        headers={"If-Match": "*"},
    )

    assert_problem(hidden, 404, "Not Found", "not_found", "Not found.")
    assert hidden == missing
    assert Role.objects.filter(pk=hidden_role.pk).exists()


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.django_db
def test_anonymous_readable_not_permitted_is_401(front_end, anonymous_may, role_in_b):
    exchange = call(
        front_end,
        None,
        "DELETE",
        f"scoped-rbac/roles/{role_in_b.pk}/",
        headers={"If-Match": "*"},
    )

    assert_problem(exchange, 401, "Unauthorized", "not_authenticated")
    assert Role.objects.filter(pk=role_in_b.pk).exists()
