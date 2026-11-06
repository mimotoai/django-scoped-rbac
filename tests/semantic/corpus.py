"""
The parity corpus: the requests both front ends must answer alike (design section
6, plan 3 Task 8), one or more per contract row and fixed rule.

Each :class:`Case` sets up rows and grants for the requesting user (`setup`
returns the names its `path`, `json` and `headers` are built from) and sends one
request. :mod:`tests.semantic.test_parity` runs every case on fresh data on each
front end and compares the two exchanges, normalized only as the design allows
(the mount prefix; ``Date``, ``Vary``, ``WWW-Authenticate`` and framework
cookies ignored).

The worked example is ``tests/worked_example.py`` (``example/...``), not the old
``tests/rest.py`` example viewset.
"""

import json as jsonlib
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from django.contrib.auth import get_user_model
from django.test.client import BOUNDARY, MULTIPART_CONTENT, encode_multipart
from django.utils.http import http_date, quote_etag

from scoped_rbac.models import Role, RoleAssignment

from ..helpers import RA, ROLE, assign, grant, make_role
from ..models import (
    ExampleAccessControlledModel,
    ExampleUndeletedModel,
    ExampleUuidPkModel,
)
from ..worked_example import example_etag, example_modified

EXAMPLE = ExampleAccessControlledModel.resource_type.iri

ROLES = "scoped-rbac/roles/"
RAS = "scoped-rbac/role-assignments/"
EXAMPLES = "example/example-access-controlled-models/"
POLICY = "scoped-rbac/user-rbac-policy/"

METHODS = ("http.GET", "http.POST", "http.PUT", "http.PATCH", "http.DELETE")
TYPES = (ROLE, RA, EXAMPLE)


@dataclass
class Case:
    """
    One request of the corpus.

    - `setup(user)` creates rows and grants (for `user`, the requesting user
      unless `who` says otherwise) and returns names; `path` is formatted with
      them, and `json` and `headers` may be callables of them. The names also
      hold ``mount`` (this front end's mount, e.g. ``"/drf/"``) and
      ``other_mount`` (the other front end's).
    - `who`: ``"user"`` (logged in, the test client's CSRF checks off),
      ``"anonymous"``, ``"csrf"`` (logged in, CSRF checks on, no token) or
      ``"csrf-token"`` (logged in, CSRF checks on, with a valid token).
    - `content` / `content_type`: a raw body (or callable of the names) and its
      media type, instead of `json` (`content_type` alone changes `json`'s).
    - `anonymous_policy`: the ``POLICY_FOR_UNAUTHENTICATED`` (policy JSON) while
      the case runs, if not the test settings'.
    - `settings`: ``SCOPED_RBAC`` entries added to the test settings while the
      case runs (e.g. ``CONDITIONAL_LIST_MAX_ROWS``).
    - `throttled`: the worked example's throttles (on both front ends, see
      ``tests/worked_example.py``) refuse the request, their ``wait()``
      returning `throttle_wait`.
    """

    id: str
    setup: Callable[[Any], dict]
    method: str
    path: str
    json: Any = None
    headers: Callable[[dict], dict] | None = None
    who: str = "user"
    content: Any = None
    content_type: str | None = None
    anonymous_policy: dict | None = None
    settings: dict | None = None
    tags: frozenset = field(default_factory=frozenset)
    throttled: bool = False
    throttle_wait: float | None = None


# Grants


def everywhere(*methods, types=TYPES):
    """A definition granting `methods` on `types`, items and lists."""
    return {
        method: [name for iri in types for name in (iri, f"{iri}/list")]
        for method in methods
    }


READ = everywhere("http.GET")
EDIT = everywhere(*METHODS)


# The world every case starts from


def world(**grants):
    """
    A setup: the user's `grants` (context -> definition, or a list of
    definitions), then the rows of every case:

    - ``role`` (in "A"), ``role_b`` (in "B"), ``missing_role`` (no such pk);
    - ``ra`` / ``ra_b``: assignments of them to ``other`` (a second user), in
      "A" / "B", ``missing_ra``;
    - ``example`` / ``example_b``: worked-example objects named "a" / "b" in "A"
      / "B", ``missing_example``; ``example_0``: one in ``""`` named "zero";
    - ``many``: a Role whose pk has two digits or more (for spellings like
      ``1_0``);
    - ``<row>_etag`` (quoted) and ``<row>_modified`` (an HTTP date) of each row.
    """

    def setup(user):
        for context, definitions in grants.items():
            if isinstance(definitions, dict):
                definitions = [definitions]
            for definition in definitions:
                grant(user, definition, context)
        other = get_user_model().objects.create(username="other")
        role = make_role({"http.GET": ["thing"]}, "A")
        role_b = make_role({"http.GET": ["thing"]}, "B")
        ra = assign(other, role, "A")
        ra_b = assign(other, role_b, "B")
        example = ExampleAccessControlledModel.objects.create(
            name="a", rbac_context="A"
        )
        example_b = ExampleAccessControlledModel.objects.create(
            name="b", rbac_context="B"
        )
        example_0 = ExampleAccessControlledModel.objects.create(
            name="zero", rbac_context=""
        )
        many = role_b
        while many.pk < 10:
            many = make_role({"filler": [str(many.pk)]}, "A")
        names = {
            "user": user.pk if user is not None else None,
            "other": other.pk,
            "many": many.pk,
            "missing_role": Role.objects.order_by("-pk").first().pk + 1,
            "missing_ra": RoleAssignment.objects.order_by("-pk").first().pk + 1,
            "missing_example": (
                ExampleAccessControlledModel.objects.order_by("-pk").first().pk + 1
            ),
        }
        for name, row in (
            ("role", role),
            ("role_b", role_b),
            ("ra", ra),
            ("ra_b", ra_b),
        ):
            names[name] = row.pk
            names[f"{name}_etag"] = quote_etag(row.etag)
            names[f"{name}_modified"] = http_date(row.modified_at.timestamp())
        for name, row in (
            ("example", example),
            ("example_b", example_b),
            ("example_0", example_0),
        ):
            names[name] = row.pk
            names[f"{name}_etag"] = quote_etag(example_etag(row))
            names[f"{name}_modified"] = http_date(example_modified(row).timestamp())
        return names

    return setup


def role_iri(n, pk_name="role", mount="mount"):
    return f"http://testserver{n[mount]}{ROLES}{n[pk_name]}/"


def user_iri(n, name="other"):
    return f"urn:scoped-rbac:user:{n[name]}"


def if_match(row):
    return lambda n: {"If-Match": n[f"{row}_etag"]}


# The resources: their item and list paths, a valid body, a valid PATCH body.


@dataclass(frozen=True)
class Resource:
    name: str
    iri: str
    list_path: str
    row: str  # the name of its row in "A" (and "<row>_b" in "B")
    body: Callable[[dict], dict]
    patch: Callable[[dict], dict]

    def item(self, row=None):
        return self.list_path + "{" + (row or self.row) + "}/"


RESOURCES = [
    Resource(
        "role",
        ROLE,
        ROLES,
        "role",
        lambda n: {"rbac_context": "A", "definition": {"http.GET": ["other"]}},
        lambda n: {"definition": {"http.GET": ["patched"]}},
    ),
    Resource(
        "ra",
        RA,
        RAS,
        "ra",
        lambda n: {
            "rbac_context": "A",
            "user": user_iri(n),
            "role": role_iri(n, "role_b"),
        },
        lambda n: {"role": role_iri(n, "role_b")},
    ),
    Resource(
        "example",
        EXAMPLE,
        EXAMPLES,
        "example",
        lambda n: {"rbac_context": "A", "name": "replaced"},
        lambda n: {"name": "patched"},
    ),
]


def _body_in(body, context):
    def build(n):
        return {**body(n), "rbac_context": context}

    return build


def _no_body(_n):
    return None


CASES: list[Case] = []


def case(*args, **kwargs):
    CASES.append(Case(*args, **kwargs))


# Item reads, conditional reads, hidden and missing objects

for r in RESOURCES:
    item, row = r.item(), r.row
    hidden, missing = r.item(f"{row}_b"), r.item(f"missing_{row}")
    reader = world(A=READ)
    for method in ("GET", "HEAD"):
        m = method.lower()
        case(f"{r.name}-{m}", reader, method, item)
        case(f"{r.name}-{m}-hidden", reader, method, hidden)
        case(f"{r.name}-{m}-missing", reader, method, missing)
        case(
            f"{r.name}-{m}-304-etag",
            reader,
            method,
            item,
            headers=lambda n, row=row: {"If-None-Match": n[f"{row}_etag"]},
        )
        case(
            f"{r.name}-{m}-304-star",
            reader,
            method,
            item,
            headers=lambda n: {"If-None-Match": "*"},
        )
        case(
            f"{r.name}-{m}-304-date",
            reader,
            method,
            item,
            headers=lambda n, row=row: {"If-Modified-Since": n[f"{row}_modified"]},
        )
        case(
            f"{r.name}-{m}-200-stale-etag",
            reader,
            method,
            item,
            headers=lambda n: {"If-None-Match": '"stale"'},
        )
        case(
            f"{r.name}-{m}-200-old-date",
            reader,
            method,
            item,
            headers=lambda n: {"If-Modified-Since": "Mon, 01 Jan 2001 00:00:00 GMT"},
        )
        for kind, path, etag in (
            ("hidden", hidden, f"{row}_b_etag"),
            ("missing", missing, f"{row}_b_etag"),
        ):
            case(
                f"{r.name}-{m}-{kind}-if-none-match",
                reader,
                method,
                path,
                headers=lambda n, etag=etag: {"If-None-Match": n[etag]},
            )
            case(
                f"{r.name}-{m}-{kind}-if-none-match-star",
                reader,
                method,
                path,
                headers=lambda n: {"If-None-Match": "*"},
            )
            case(
                f"{r.name}-{m}-{kind}-if-modified-since",
                reader,
                method,
                path,
                headers=lambda n: {
                    "If-Modified-Since": "Fri, 01 Jan 2100 00:00:00 GMT"
                },
            )
    case(f"{r.name}-get-anonymous", world(), "GET", item, who="anonymous")
    case(f"{r.name}-get-no-grant", world(A=everywhere("http.PUT")), "GET", item)


# Writes: 200/204, preconditions (428, 412, malformed), hidden and missing,
# visible but not permitted, moves.

for r in RESOURCES:
    item, row = r.item(), r.row
    hidden, missing = r.item(f"{row}_b"), r.item(f"missing_{row}")
    editor = world(A=EDIT)
    bodies = {"PUT": r.body, "PATCH": r.patch, "DELETE": _no_body}
    for method, body in bodies.items():
        m = method.lower()
        case(f"{r.name}-{m}-ok", editor, method, item, body, if_match(row))
        case(
            f"{r.name}-{m}-ok-if-unmodified-since",
            editor,
            method,
            item,
            body,
            lambda n, row=row: {"If-Unmodified-Since": n[f"{row}_modified"]},
        )
        case(
            f"{r.name}-{m}-ok-if-match-star",
            editor,
            method,
            item,
            body,
            lambda n: {"If-Match": "*"},
        )
        case(f"{r.name}-{m}-428", editor, method, item, body)
        case(
            f"{r.name}-{m}-412",
            editor,
            method,
            item,
            body,
            lambda n: {"If-Match": '"stale"'},
        )
        case(
            f"{r.name}-{m}-412-date",
            editor,
            method,
            item,
            body,
            lambda n: {"If-Unmodified-Since": "Mon, 01 Jan 2001 00:00:00 GMT"},
        )
        case(
            f"{r.name}-{m}-400-malformed-if-match",
            editor,
            method,
            item,
            body,
            lambda n: {"If-Match": "not-quoted"},
        )
        for kind, path in (("hidden", hidden), ("missing", missing)):
            case(f"{r.name}-{m}-{kind}", editor, method, path, body)
            case(
                f"{r.name}-{m}-{kind}-if-match-star",
                editor,
                method,
                path,
                body,
                lambda n: {"If-Match": "*"},
            )
            case(
                f"{r.name}-{m}-{kind}-if-match",
                editor,
                method,
                path,
                body,
                lambda n, row=row: {"If-Match": n[f"{row}_b_etag"]},
            )
        # May read in "A", and use the method only in "B".
        case(
            f"{r.name}-{m}-visible-403",
            world(
                A=everywhere("http.GET", types=[r.iri]),
                B=everywhere(f"http.{method}", types=[r.iri]),
            ),
            method,
            item,
            None if method == "DELETE" else _body_in(body, "A"),
            if_match(row),
        )
        case(
            f"{r.name}-{m}-anonymous",
            world(),
            method,
            item,
            body,
            if_match(row),
            who="anonymous",
        )
        case(f"{r.name}-{m}-no-grant", world(A=READ), method, item, body, if_match(row))
    for method, body in (("PUT", r.body), ("PATCH", r.patch)):
        m = method.lower()
        grants_write_only = world(
            A=everywhere("http.GET", f"http.{method}", types=[r.iri]),
            B=everywhere(f"http.{method}", types=[r.iri]),
        )
        case(
            f"{r.name}-{m}-into-write-only-context",
            grants_write_only,
            method,
            item,
            _body_in(body, "B"),
            if_match(row),
        )
        case(
            f"{r.name}-{m}-into-forbidden-context",
            editor,
            method,
            item,
            _body_in(body, "C"),
            if_match(row),
        )
        case(
            f"{r.name}-{m}-into-reserved-context",
            world(**{"A": EDIT, "__x": EDIT}),
            method,
            item,
            _body_in(body, "__x"),
            if_match(row),
        )


# Deeply nested bodies: one json.loads parses (3000 levels) is read alike by
# both front ends (and compared iteratively when its charset isn't UTF-8); one
# too deep for the interpreter (100000) is a 400 parse_error, not a 500.
def _deep(depth, wrap):
    nested = "[" * depth + "]" * depth
    return wrap.replace("NESTED", nested)


for depth in (3000, 100000):
    for shape, wrap in (
        ("list", "NESTED"),
        ("field", '{"rbac_context": "A", "name": NESTED}'),
    ):
        for charset in ("utf-8", "latin-1"):
            for method, path, headers in (
                ("POST", EXAMPLES, None),
                ("PUT", EXAMPLES + "{example}/", if_match("example")),
            ):
                case(
                    f"deep-{depth}-{shape}-{charset}-{method.lower()}",
                    world(**{"": EDIT, "A": EDIT}),
                    method,
                    path,
                    headers=headers,
                    content=_deep(depth, wrap).encode(),
                    content_type=f"application/json; charset={charset}",
                )


# A body that is not a JSON object: {} to contexts_from and conditions, on both
# front ends (POST: the default ""; PUT: keeps the object's context).
for label, raw in (
    ("string", '"x"'),
    ("number", "5"),
    ("null", "null"),
    ("list", "[1]"),
):
    for method, path, headers in (
        ("POST", EXAMPLES, None),
        ("PUT", EXAMPLES + "{example}/", if_match("example")),
    ):
        for grants_label, setup in (
            ("granted", world(**{"": EDIT, "A": EDIT})),
            ("in-a", world(A=EDIT)),
        ):
            case(
                f"non-object-{label}-{method.lower()}-{grants_label}",
                setup,
                method,
                path,
                headers=headers,
                content=raw,
                content_type="application/json",
            )


# Reserved contexts: refused (400) whatever the user's grants, before the save
# for a body that names one (every grant is also held in __SOME_CONTEXT__), and
# for a PATCH after the object check (DRF: after the save, the reserved check
# before the permission check).

for r in RESOURCES:
    item, row = r.item(), r.row
    for label, context in (
        ("some-context", "__SOME_CONTEXT__"),
        ("reserved-no-grant", "__x"),
        ("star", "*"),
    ):
        for method, body in (("PUT", r.body), ("PATCH", r.patch)):
            case(
                f"{r.name}-{method.lower()}-into-{label}",
                world(A=EDIT),
                method,
                item,
                _body_in(body, context),
                if_match(row),
            )
        case(
            f"{r.name}-create-into-{label}",
            world(A=EDIT),
            "POST",
            r.list_path,
            _body_in(r.body, context),
        )


# A PUT that omits rbac_context keeps the object's (DRF's ModelSerializer
# update, ninja's exclude_unset): checked as a PATCH is, in SOME_CONTEXT at the
# request level and on the object's current contexts, not in "".

for r in RESOURCES:
    item, row = r.item(), r.row

    def _without_context(n, body=r.body):
        return {k: v for k, v in body(n).items() if k != "rbac_context"}

    case(
        f"{r.name}-put-keeps-context",
        world(A=EDIT),
        "PUT",
        item,
        _without_context,
        if_match(row),
    )
    case(
        f"{r.name}-put-keeps-context-hidden",
        world(**{"": EDIT}),
        "PUT",
        item,
        _without_context,
        if_match(row),
    )
    case(
        f"{r.name}-put-keeps-context-visible",
        world(**{"": EDIT}, A=READ),
        "PUT",
        item,
        _without_context,
        if_match(row),
    )


# Creates

for r in RESOURCES:
    editor = world(A=EDIT)
    case(f"{r.name}-create", editor, "POST", r.list_path, r.body)
    case(
        f"{r.name}-create-forbidden-context",
        editor,
        "POST",
        r.list_path,
        _body_in(r.body, "C"),
    )
    case(
        f"{r.name}-create-reserved-context",
        world(**{"A": EDIT, "__x": EDIT}),
        "POST",
        r.list_path,
        _body_in(r.body, "__x"),
    )
    case(
        f"{r.name}-create-superuser-reserved-context",
        world(**{"*": EDIT}),
        "POST",
        r.list_path,
        _body_in(r.body, "__secret"),
    )
    case(
        f"{r.name}-create-anonymous",
        world(),
        "POST",
        r.list_path,
        r.body,
        who="anonymous",
    )
    case(f"{r.name}-create-no-grant", world(A=READ), "POST", r.list_path, r.body)
    case(f"{r.name}-create-empty-body", editor, "POST", r.list_path)


# Conditional creates (#62): the preconditions of a POST evaluated against the
# list as the requester would GET it, after authorization. (The current list
# ETag, which no setup name gives, is tests/test_create_preconditions.py's.)

_PAST = "Sat, 01 Jan 2000 00:00:00 GMT"

for r in RESOURCES:
    editor = world(A=EDIT)
    for label, headers in (
        ("if-match-stale", {"If-Match": '"nope"'}),
        ("if-match-weak", {"If-Match": 'W/"nope"'}),
        ("if-match-any", {"If-Match": "*"}),
        ("if-none-match-any", {"If-None-Match": "*"}),
        ("if-none-match-other", {"If-None-Match": '"nope"'}),
        ("if-unmodified-since-past", {"If-Unmodified-Since": _PAST}),
        ("if-modified-since", {"If-Modified-Since": _PAST}),
        ("malformed-if-match", {"If-Match": "bad etag"}),
        ("malformed-if-none-match", {"If-None-Match": "bad etag"}),
    ):
        case(
            f"{r.name}-create-{label}",
            editor,
            "POST",
            r.list_path,
            r.body,
            lambda n, headers=headers: headers,
        )
    case(
        f"{r.name}-create-if-match-no-grant",
        world(A=READ),
        "POST",
        r.list_path,
        r.body,
        lambda n: {"If-Match": "bad etag"},
    )
    case(
        f"{r.name}-create-if-match-anonymous",
        world(),
        "POST",
        r.list_path,
        r.body,
        lambda n: {"If-Match": '"nope"'},
        who="anonymous",
    )
    case(
        f"{r.name}-create-if-match-create-only",
        world(A=everywhere("http.POST", types=(r.iri,)), B=READ),
        "POST",
        r.list_path,
        r.body,
        lambda n: {"If-Match": '"nope"'},
    )
    # A list's preconditions with a bad page parameter: which comes first.
    case(
        f"{r.name}-list-if-none-match-any-bad-page",
        world(A=READ),
        "GET",
        r.list_path + "?page=x",
        headers=lambda n: {"If-None-Match": "*"},
    )
    case(
        f"{r.name}-list-if-none-match-any-past-last-page",
        world(A=READ),
        "GET",
        r.list_path + "?page=99",
        headers=lambda n: {"If-None-Match": "*"},
    )


# Lists: pages, HEAD, bad page parameters

for r in RESOURCES:
    reader = world(A=READ, B=READ)
    lst = r.list_path
    case(f"{r.name}-list", reader, "GET", lst)
    case(f"{r.name}-list-head", reader, "HEAD", lst)
    case(f"{r.name}-list-page-1", reader, "GET", lst + "?page_size=1")
    case(f"{r.name}-list-page-2", reader, "GET", lst + "?page=2&page_size=1")
    case(f"{r.name}-list-head-page-2", reader, "HEAD", lst + "?page=2&page_size=1")
    case(f"{r.name}-list-past-last-page", reader, "GET", lst + "?page=99")
    case(f"{r.name}-list-only-a", world(A=READ), "GET", lst)
    for query in (
        "page=0",
        "page=x",
        "page=",
        "page_size=0",
        "page_size=1001",
        "page_size=x",
        "page=0&page_size=0",
    ):
        case(f"{r.name}-list-bad-{query}", reader, "GET", f"{lst}?{query}")
    case(f"{r.name}-list-max-page-size", reader, "GET", lst + "?page_size=1000")
    # Integers as a query string spells them: what pydantic's lax int (ninja's
    # page parameters) accepts, DRF's RbacPagination accepts, and nothing else.
    for label, value in (
        ("1.0", "1.0"),
        ("arabic-indic-3", "%D9%A3"),
        ("space-2", "%202"),
        ("nbsp-2", "%C2%A02"),
        ("1_0", "1_0"),
        ("1.5", "1.5"),
        ("plus-2", "%2B2"),
        ("2.00", "2.00"),
        ("1e0", "1e0"),
        ("1.", "1."),
        ("fullwidth-1", "%EF%BC%91"),
    ):
        case(
            f"{r.name}-list-page-spelled-{label}", reader, "GET", f"{lst}?page={value}"
        )
        case(
            f"{r.name}-list-page-size-spelled-{label}",
            reader,
            "GET",
            f"{lst}?page_size={value}",
        )
    case(
        f"{r.name}-list-if-none-match",
        reader,
        "GET",
        lst,
        headers=lambda n: {"If-None-Match": "*"},
    )
    case(f"{r.name}-list-anonymous", world(), "GET", lst, who="anonymous")
    case(f"{r.name}-list-no-grant", world(A=everywhere("http.PUT")), "GET", lst)
    # The request-level check comes before the page parameters, as in DRF.
    for query in ("page=x", "page_size=0"):
        case(
            f"{r.name}-list-anonymous-bad-{query}",
            world(),
            "GET",
            f"{lst}?{query}",
            who="anonymous",
        )
        case(
            f"{r.name}-list-no-grant-bad-{query}",
            world(A=everywhere("http.PUT")),
            "GET",
            f"{lst}?{query}",
        )
        case(
            f"{r.name}-list-head-no-grant-bad-{query}",
            world(A=everywhere("http.PUT")),
            "HEAD",
            f"{lst}?{query}",
        )

# A conditional list grant, with pagination (plan 3 review focus 4).


def _conditional_list(user):
    names = world(
        A={
            "http.GET": {
                f"{EXAMPLE}/list": {"condition": "name.startsWith('keep')"},
                EXAMPLE: {"condition": "name.startsWith('keep')"},
            }
        },
        B={"http.GET": {f"{EXAMPLE}/list": {"condition": "name == 'keep-b'"}}},
    )(user)
    for n in range(5):
        ExampleAccessControlledModel.objects.create(name=f"keep-{n}", rbac_context="A")
        ExampleAccessControlledModel.objects.create(name=f"drop-{n}", rbac_context="A")
    ExampleAccessControlledModel.objects.create(name="keep-b", rbac_context="B")
    ExampleAccessControlledModel.objects.create(name="keep-c", rbac_context="C")
    return names


for page in (1, 2, 3, 4):
    case(
        f"conditional-list-page-{page}",
        _conditional_list,
        "GET",
        f"{EXAMPLES}?page={page}&page_size=2",
    )
case("conditional-list-all", _conditional_list, "GET", EXAMPLES)
case(
    "conditional-list-head-page-2",
    _conditional_list,
    "HEAD",
    f"{EXAMPLES}?page=2&page_size=2",
)


# The limit on the objects a conditional list grant is evaluated on
# (SCOPED_RBAC["CONDITIONAL_LIST_MAX_ROWS"]): _conditional_list has 13 candidates
# (the objects in "A" and "B"; "C" is not granted). At the limit the list is as
# without one; over it, the same 400 problem from both front ends.
for max_rows, label in ((13, "at-limit"), (12, "over-limit")):
    case(
        f"conditional-list-{label}",
        _conditional_list,
        "GET",
        EXAMPLES,
        settings={"CONDITIONAL_LIST_MAX_ROWS": max_rows},
    )
    # The limit comes before the page parameters, as in DRF.
    for query in ("page=x", "page_size=0", "page=1&page_size=1001"):
        case(
            f"conditional-list-{label}-bad-{query}",
            _conditional_list,
            "GET",
            f"{EXAMPLES}?{query}",
            settings={"CONDITIONAL_LIST_MAX_ROWS": max_rows},
        )


# Throttles (the worked example's, refusing): DRF's order is authentication, the
# request-level check, the throttles, then the list's per-object filter (and its
# CONDITIONAL_LIST_MAX_ROWS limit) and the page parameters. A request the check
# refuses is answered before the throttles; any other is throttled (429), however
# large its conditional list or bad its page.
for method in ("GET", "HEAD"):
    m = method.lower()
    for query in ("", "?page=x"):
        case(
            f"throttled-list-{m}{query}",
            world(A=READ),
            method,
            EXAMPLES + query,
            throttled=True,
        )
        case(
            f"throttled-conditional-list-over-limit-{m}{query}",
            _conditional_list,
            method,
            EXAMPLES + query,
            settings={"CONDITIONAL_LIST_MAX_ROWS": 12},
            throttled=True,
        )
        case(
            f"throttled-list-anonymous-{m}{query}",
            world(),
            method,
            EXAMPLES + query,
            who="anonymous",
            throttled=True,
        )
        case(
            f"throttled-list-no-grant-{m}{query}",
            world(A=everywhere("http.PUT")),
            method,
            EXAMPLES + query,
            throttled=True,
        )
# The wait, in Retry-After and the problem's detail (rounded up, as both do).
# A wait of 0: the detail says 0 seconds, and no Retry-After is sent (as DRF).
for wait in (0, 0.2, 0.5, 1, 2.5):
    case(
        f"throttled-list-wait-{wait}",
        world(A=READ),
        "GET",
        EXAMPLES,
        throttled=True,
        throttle_wait=wait,
    )
    case(
        f"throttled-conditional-list-over-limit-wait-{wait}",
        _conditional_list,
        "GET",
        EXAMPLES,
        settings={"CONDITIONAL_LIST_MAX_ROWS": 12},
        throttled=True,
        throttle_wait=wait,
    )


# Throttled item and create requests (the worked example's throttles): DRF's
# order is authentication (and its CSRF check), the request-level check (which
# reads a PUT's or POST's body: a body that is not JSON is a 400 there, one of
# another media type a 415), the throttles, then the lookup (404 hidden or
# missing, 403), the preconditions and the body's validation. OPTIONS needs no
# grant but is throttled.
def _example_items():
    example = next(r for r in RESOURCES if r.name == "example")
    item, row = example.item(), example.row
    yield "GET", item, None, None
    yield "HEAD", item, None, None
    yield "PUT", item, example.body, if_match(row)
    yield "PATCH", item, example.patch, if_match(row)
    yield "DELETE", item, None, if_match(row)
    yield "POST", EXAMPLES, example.body, None


for method, path, body, headers in _example_items():
    m = method.lower()
    for who, label, setup in (
        ("user", "granted", world(A=EDIT)),
        ("user", "no-grant", world(A=everywhere("http.OPTIONS"))),
        ("user", "read-only", world(A=READ)),
        ("anonymous", "anonymous", world()),
        ("csrf", "csrf", world(A=EDIT)),
    ):
        case(
            f"throttled-item-{m}-{label}",
            setup,
            method,
            path,
            body,
            headers,
            who=who,
            throttled=True,
        )
    case(
        f"throttled-item-{m}-wait",
        world(A=EDIT),
        method,
        path,
        body,
        headers,
        throttled=True,
        throttle_wait=2.5,
    )
    if path != EXAMPLES:
        for kind in ("example_b", "missing_example"):
            case(
                f"throttled-item-{m}-{kind}",
                world(A=EDIT),
                method,
                EXAMPLES + "{" + kind + "}/",
                body,
                headers,
                throttled=True,
            )
    if body is not None:
        for label, content, content_type in (
            ("not-json", "{", "application/json"),
            ("form", "name=x", "application/x-www-form-urlencoded"),
            ("list", "[]", "application/json"),
        ):
            for who_label, setup in (("granted", world(A=EDIT)), ("no-grant", world())):
                case(
                    f"throttled-item-{m}-{label}-{who_label}",
                    setup,
                    method,
                    path,
                    headers=headers,
                    content=content,
                    content_type=content_type,
                    throttled=True,
                )
# Bodies decoded as DRF's JSONParser decodes them: with the Content-Type's
# charset (one Python does not know is ignored, a codec that is not a text
# encoding is a 400), else UTF-8; a byte-order mark or bytes the charset
# cannot decode are a 400 parse_error. A body both decode is then checked.
_ENCODED_BODY = '{"rbac_context": "A", "name": "\u00e9t\u00e9"}'
_ENCODED_BODIES = (
    ("utf8", _ENCODED_BODY.encode(), "application/json"),
    ("utf8-bom", b"\xef\xbb\xbf" + _ENCODED_BODY.encode(), "application/json"),
    ("utf16-as-utf8", _ENCODED_BODY.encode("utf-16"), "application/json"),
    (
        "utf16-charset",
        _ENCODED_BODY.encode("utf-16"),
        "application/json; charset=utf-16",
    ),
    (
        "latin1-charset",
        _ENCODED_BODY.encode("latin-1"),
        "application/json; charset=latin-1",
    ),
    ("latin1-as-utf8", _ENCODED_BODY.encode("latin-1"), "application/json"),
    (
        "unknown-charset",
        _ENCODED_BODY.encode(),
        "application/json; charset=no-such-charset",
    ),
    (
        "unknown-charset-latin1",
        _ENCODED_BODY.encode("latin-1"),
        "application/json; charset=no-such-charset",
    ),
    (
        "hex-charset",
        _ENCODED_BODY.encode().hex().encode(),
        "application/json; charset=hex",
    ),
    (
        "utf8-sig-charset",
        b"\xef\xbb\xbf" + _ENCODED_BODY.encode(),
        "application/json; charset=utf-8-sig",
    ),
    ("utf32-as-utf8", _ENCODED_BODY.encode("utf-32"), "application/json"),
    # Mislabelled: both the declared charset and a reading of the bytes as
    # JSON (ninja's parser, json.loads of the bytes) decode it, to other
    # values ("Ã©tÃ©" / "été"): a 400 parse_error in both front ends.
    (
        "utf8-as-latin1",
        _ENCODED_BODY.encode(),
        "application/json; charset=latin-1",
    ),
    (
        "utf8-as-cp1252",
        '{"rbac_context": "A", "name": "\u20acuro"}'.encode(),
        "application/json; charset=cp1252",
    ),
)
for method, path in (("PUT", EXAMPLES + "{example}/"), ("POST", EXAMPLES)):
    m = method.lower()
    for label, content, content_type in _ENCODED_BODIES:
        for throttled in (False, True):
            case(
                f"{'throttled-' if throttled else ''}encoded-{m}-{label}",
                world(A=EDIT),
                method,
                path,
                headers=if_match("example") if method == "PUT" else None,
                content=content,
                content_type=content_type,
                throttled=throttled,
            )


# A body's contexts given as a list (rbac_context, or rbac_contexts): every
# value is checked, in both front ends (scoped_rbac.access.body_contexts).
for label, body in (
    (
        "contexts-one-forbidden",
        {"rbac_context": "A", "name": "x", "rbac_contexts": ["A", "B"]},
    ),
    ("contexts-allowed", {"rbac_context": "A", "name": "x", "rbac_contexts": ["A"]}),
    ("context-list-one-forbidden", {"rbac_context": ["A", "B"], "name": "x"}),
    ("context-list-allowed", {"rbac_context": ["A"], "name": "x"}),
    ("context-list-empty", {"rbac_context": [], "name": "x"}),
    # rbac_contexts never replaces the default rbac_context "", which is
    # written: checked too (no grant in "" here).
    ("contexts-only", {"name": "x", "rbac_contexts": ["A"]}),
    ("contexts-only-str", {"name": "x", "rbac_contexts": "A"}),
    ("contexts-only-empty", {"name": "x", "rbac_contexts": []}),
    (
        "context-a-contexts-b",
        {"rbac_context": "A", "name": "x", "rbac_contexts": ["B"]},
    ),
):
    case(f"listed-{label}-post", world(A=EDIT), "POST", EXAMPLES, body)
    case(
        f"listed-{label}-put",
        world(A=EDIT),
        "PUT",
        EXAMPLES + "{example}/",
        body,
        if_match("example"),
    )


# A body's rbac_contexts is no way past the written column (rbac_context), the
# default request-level check: may write only in "", object in "".
for label, body in (
    ("list", {"rbac_context": "B", "name": "x", "rbac_contexts": [""]}),
    ("str", {"rbac_context": "B", "name": "x", "rbac_contexts": ""}),
):
    case(
        f"listed-into-b-contexts-{label}-put",
        world(**{"": EDIT}),
        "PUT",
        EXAMPLES + "{example_0}/",
        body,
        if_match("example_0"),
    )
    case(
        f"listed-into-b-contexts-{label}-post",
        world(**{"": EDIT}),
        "POST",
        EXAMPLES,
        body,
    )


# Both contexts of a body allowed: the write goes through.
for method, path, headers in (
    ("POST", EXAMPLES, None),
    ("PUT", EXAMPLES + "{example}/", if_match("example")),
):
    case(
        f"listed-context-a-contexts-b-allowed-{method.lower()}",
        world(A=EDIT, B=EDIT),
        method,
        path,
        {"rbac_context": "A", "name": "x", "rbac_contexts": ["B"]},
        headers,
    )
    case(
        f"listed-contexts-only-allowed-{method.lower()}",
        world(**{"": EDIT, "A": EDIT}),
        method,
        path,
        {"name": "x", "rbac_contexts": ["A"]},
        headers,
    )


# Delegation: "may assign role X" (a create's grant conditional on the body's
# role and user IRIs) holds alike for the body, before the save, and for the
# saved RoleAssignment after it (RoleAssignment.cel_resource gives its user
# and role IRIs as the API's bodies carry them).
def _delegation(condition):
    def setup(user):
        names = world(A=READ)(user)
        expression = condition(names)
        grant(user, {"http.POST": {RA: {"condition": expression}}}, "A")
        return names

    return setup


_RA = next(r for r in RESOURCES if r.name == "ra")
for label, condition in (
    ("role", lambda n: f"role.endsWith('/roles/{n['role_b']}/')"),
    ("other-role", lambda n: f"role.endsWith('/roles/{n['role']}/')"),
    ("user", lambda n: f"user == 'urn:scoped-rbac:user:{n['other']}'"),
    ("other-user", lambda n: f"user == 'urn:scoped-rbac:user:{n['user']}'"),
):
    case(f"delegated-ra-create-{label}", _delegation(condition), "POST", RAS, _RA.body)


# Preconditions under the throttles: the 429 comes first.
for method, headers in (
    ("GET", lambda n: {"If-None-Match": n["example_etag"]}),
    ("HEAD", lambda n: {"If-Modified-Since": n["example_modified"]}),
    ("PUT", None),
    ("PATCH", lambda n: {"If-Match": '"stale"'}),
    ("DELETE", lambda n: {"If-Match": "not-quoted"}),
):
    example = next(r for r in RESOURCES if r.name == "example")
    case(
        f"throttled-item-{method.lower()}-preconditions",
        world(A=EDIT),
        method,
        example.item(),
        {"PUT": example.body, "PATCH": example.patch}.get(method),
        headers,
        throttled=True,
    )
for who in ("anonymous", "user"):
    for path in (EXAMPLES, EXAMPLES + "{example}/"):
        case(
            f"throttled-options-{who}-{path}",
            world(),
            "OPTIONS",
            path,
            who=who,
            throttled=True,
        )


def _conditional_anywhere_list(user):
    names = world(
        **{"*": {"http.GET": {f"{EXAMPLE}/list": {"condition": "name != 'b'"}}}}
    )(user)
    for n in range(3):
        ExampleAccessControlledModel.objects.create(name=f"x-{n}", rbac_context="Z")
    return names


# 6 candidates: "a", "b", "zero" and the three in "Z".
for max_rows, label in ((6, "at-limit"), (5, "over-limit")):
    case(
        f"conditional-anywhere-list-{label}",
        _conditional_anywhere_list,
        "GET",
        EXAMPLES,
        settings={"CONDITIONAL_LIST_MAX_ROWS": max_rows},
    )


# OPTIONS (anonymous, and a user without grants)

for path in (
    ROLES,
    RAS,
    EXAMPLES,
    POLICY,
    ROLES + "{role}/",
    RAS + "{ra}/",
    EXAMPLES + "{example}/",
    ROLES + "{missing_role}/",
):
    for who in ("anonymous", "user"):
        case(f"options-{who}-{path}", world(), "OPTIONS", path, who=who)

# OPTIONS by requesters with grants: Allow is each method's checks, as DRF makes
# them (scrudful 0.10); an object the requester may not read is a 404 once a
# method passes its request-level check, whichever method that is.

_WRITES = everywhere("http.PUT", "http.PATCH", "http.DELETE")
_GRANTEES = {
    "editor": world(A=EDIT),
    "write-only": world(A=_WRITES),
    "reads-a-writes-b": world(A=READ, B=_WRITES),
}

for path in (
    ROLES,
    RAS,
    EXAMPLES,
    ROLES + "{role}/",
    RAS + "{ra}/",
    EXAMPLES + "{example}/",
    ROLES + "{role_b}/",
    EXAMPLES + "{example_b}/",
    ROLES + "{missing_role}/",
):
    for label, grantee in _GRANTEES.items():
        case(f"options-{label}-{path}", grantee, "OPTIONS", path)
    # A session without a CSRF token: OPTIONS is safe, so no CSRF check.
    case(f"options-editor-csrf-{path}", world(A=EDIT), "OPTIONS", path, who="csrf")


# 405: a method the path does not serve (before the RBAC gate; for a logged-in
# session without a CSRF token, the CSRF 403 first).

for method, path in (
    ("PATCH", ROLES),
    ("PUT", ROLES),
    ("DELETE", RAS),
    ("POST", ROLES + "{role}/"),
    ("POST", EXAMPLES + "{example}/"),
    ("PUT", EXAMPLES),
    ("POST", POLICY),
    ("DELETE", POLICY),
    ("TRACE", ROLES),
):
    m = method.lower()
    case(f"405-{m}-{path}", world(A=READ), method, path, {})
    case(f"405-{m}-anonymous-{path}", world(), method, path, {}, who="anonymous")
    case(f"405-{m}-csrf-{path}", world(A=READ), method, path, {}, who="csrf")
    case(
        f"405-{m}-csrf-token-{path}", world(A=READ), method, path, {}, who="csrf-token"
    )


# Accept and ?format= (P3-18): both answer JSON whatever the request asks for,
# never a 406 and never DRF's browsable API, on successes and errors alike.

ACCEPTS = {
    "ld-json": "application/ld+json",
    "problem-json": "application/problem+json",
    "xml": "application/xml",
    "html": "text/html",
    "any": "*/*",
    "html-browser": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
}
for label, accept in ACCEPTS.items():
    for target, method, path, setup, body, headers in (
        ("role-get", "GET", ROLES + "{role}/", world(A=READ), None, None),
        ("role-get-hidden", "GET", ROLES + "{role_b}/", world(A=READ), None, None),
        (
            "role-get-missing",
            "GET",
            ROLES + "{missing_role}/",
            world(A=READ),
            None,
            None,
        ),
        ("role-head", "HEAD", ROLES + "{role}/", world(A=READ), None, None),
        ("role-list", "GET", ROLES, world(A=READ), None, None),
        ("role-get-anonymous", "GET", ROLES + "{role}/", world(), None, None),
        (
            "role-patch",
            "PATCH",
            ROLES + "{role}/",
            world(A=EDIT),
            {"definition": {}},
            "role",
        ),
        (
            "role-create",
            "POST",
            ROLES,
            world(A=EDIT),
            {"rbac_context": "A", "definition": {}},
            None,
        ),
        ("role-create-400", "POST", ROLES, world(A=EDIT), {"rbac_context": "A"}, None),
        ("example-get", "GET", EXAMPLES + "{example}/", world(A=READ), None, None),
        ("policy-get", "GET", POLICY, world(A=READ), None, None),
    ):

        def accept_headers(n, accept=accept, row=headers):
            sent = {"Accept": accept}
            if row is not None:
                sent["If-Match"] = n[f"{row}_etag"]
            return sent

        case(
            f"accept-{label}-{target}",
            setup,
            method,
            path,
            body,
            accept_headers,
            who="anonymous" if target.endswith("-anonymous") else "user",
        )
for fmt in ("api", "json", "xml", "html"):
    for target, path, setup in (
        ("role-get", ROLES + "{role}/", world(A=READ)),
        ("role-get-hidden", ROLES + "{role_b}/", world(A=READ)),
        ("role-get-missing", ROLES + "{missing_role}/", world(A=READ)),
        ("role-list", ROLES, world(A=READ)),
        ("policy-get", POLICY, world(A=READ)),
    ):
        case(f"format-{fmt}-{target}", setup, "GET", f"{path}?format={fmt}")
    # A page's next and previous links keep the request's query, ?format= too.
    case(
        f"format-{fmt}-role-list-page-2",
        world(A=READ),
        "GET",
        f"{ROLES}?page=2&page_size=2&format={fmt}",
    )


# The policy endpoint

case("policy-get", world(A=READ, B=everywhere("http.PUT")), "GET", POLICY)
case("policy-head", world(A=READ), "HEAD", POLICY)
case("policy-get-anonymous", world(), "GET", POLICY, who="anonymous")
case(
    "policy-get-conditional",
    world(A={"http.GET": {ROLE: {"condition": "rbac_context == 'A'"}}}),
    "GET",
    POLICY,
)


# CSRF (P3-12): a logged-in session's unsafe request needs the token.

for r in RESOURCES:
    editor = world(A=EDIT)
    for who in ("csrf", "csrf-token"):
        case(f"{r.name}-create-{who}", editor, "POST", r.list_path, r.body, who=who)
        case(
            f"{r.name}-put-{who}",
            editor,
            "PUT",
            r.item(),
            r.body,
            if_match(r.row),
            who=who,
        )
        case(
            f"{r.name}-patch-{who}",
            editor,
            "PATCH",
            r.item(),
            r.patch,
            if_match(r.row),
            who=who,
        )
        case(
            f"{r.name}-delete-{who}",
            editor,
            "DELETE",
            r.item(),
            None,
            if_match(r.row),
            who=who,
        )
        case(f"{r.name}-get-{who}", editor, "GET", r.item(), who=who)
        case(
            f"{r.name}-delete-hidden-{who}",
            editor,
            "DELETE",
            r.item(f"{r.row}_b"),
            None,
            lambda n: {"If-Match": "*"},
            who=who,
        )
case(
    "example-create-anonymous-csrf-checks",
    world(),
    "POST",
    EXAMPLES,
    {"name": "x"},
    who="anonymous",
)


# JSON-only bodies (P3-13, P3-15)

_NOT_JSON = {
    "text-plain": ("text/plain", '{"rbac_context": "A", "definition": {}}'),
    "text-plain-charset": ("text/plain; charset=utf-8", '{"rbac_context": "A"}'),
    "octet-stream": ("application/octet-stream", '{"rbac_context": "A"}'),
    "form": ("application/x-www-form-urlencoded", "rbac_context=A&definition=x"),
    "multipart": (
        MULTIPART_CONTENT,
        encode_multipart(BOUNDARY, {"rbac_context": "A", "definition": "x"}),
    ),
    "merge-patch": ("application/merge-patch+json", '{"rbac_context": "A"}'),
    "problem-json": ("application/problem+json", '{"rbac_context": "A"}'),
    "no-type": ("", '{"rbac_context": "A"}'),
    "garbage-type": ("not a media type", '{"rbac_context": "A"}'),
}

for r in RESOURCES:
    editor = world(A=EDIT)
    for name, (content_type, content) in _NOT_JSON.items():
        case(
            f"{r.name}-create-{name}",
            editor,
            "POST",
            r.list_path,
            content=content,
            content_type=content_type,
        )
        for method in ("PUT", "PATCH"):
            case(
                f"{r.name}-{method.lower()}-{name}",
                editor,
                method,
                r.item(),
                content=content,
                content_type=content_type,
                headers=if_match(r.row),
            )
    case(
        f"{r.name}-create-json-charset",
        editor,
        "POST",
        r.list_path,
        r.body,
        content_type="application/json; charset=utf-8",
    )
    case(
        f"{r.name}-patch-json-charset",
        editor,
        "PATCH",
        r.item(),
        r.patch,
        if_match(r.row),
        content_type="application/json; charset=utf-8",
    )
    for name, content in (
        ("not-json", "{not json"),
        ("nan", '{"rbac_context": NaN}'),
        ("empty-string", ""),
        ("trailing", '{"rbac_context": "A"} x'),
    ):
        case(
            f"{r.name}-create-parse-{name}",
            editor,
            "POST",
            r.list_path,
            content=content,
            content_type="application/json",
        )
        case(
            f"{r.name}-put-parse-{name}",
            editor,
            "PUT",
            r.item(),
            content=content,
            content_type="application/json",
            headers=if_match(r.row),
        )


# The anonymous user: hidden == missing (P3-14), readable but not permitted 401.

_ANONYMOUS_MAY = {
    "A": {
        "http.DELETE": list(TYPES),
        "http.PUT": list(TYPES),
        "http.PATCH": list(TYPES),
    },
    "B": {"http.GET": list(TYPES)},
}

# An object in "C" is hidden from the anonymous user, one in "B" readable, one in
# "A" writable.


def _anonymous_world(user):
    names = world()(user)
    other = get_user_model().objects.get(pk=names["other"])
    role_c = make_role({"http.GET": ["thing"]}, "C")
    names["role_c"] = role_c.pk
    names["ra_c"] = assign(other, role_c, "C").pk
    names["example_c"] = ExampleAccessControlledModel.objects.create(
        name="c", rbac_context="C"
    ).pk
    for name, model in (
        ("missing_role", Role),
        ("missing_ra", RoleAssignment),
        ("missing_example", ExampleAccessControlledModel),
    ):
        names[name] = model.objects.order_by("-pk").first().pk + 1
    return names


for r in RESOURCES:
    for method, body in (
        ("DELETE", _no_body),
        ("PATCH", r.patch),
        ("PUT", _body_in(r.body, "A")),
        ("GET", _no_body),
    ):
        m = method.lower()
        for kind, row in (
            ("hidden", f"{r.row}_c"),
            ("missing", f"missing_{r.row}"),
            ("readable", f"{r.row}_b"),
            ("permitted", r.row),
        ):
            case(
                f"{r.name}-{m}-anonymous-{kind}",
                _anonymous_world,
                method,
                r.item(row),
                body,
                lambda n, method=method: {} if method == "GET" else {"If-Match": "*"},
                who="anonymous",
                anonymous_policy=_ANONYMOUS_MAY,
            )


# References (Task 3 / Task 7): role and user IRIs.


def _ra_body(role=None, user=None, context="A"):
    def build(n):
        body = {"rbac_context": context}
        body["user"] = user_iri(n) if user is None else user(n)
        body["role"] = role_iri(n) if role is None else role(n)
        return body

    return build


def _many_spelled(spelling):
    def build(n):
        digits = str(n["many"])
        return f"http://testserver{n['mount']}{ROLES}{spelling(digits)}/"

    return build


_ROLE_REFERENCES = {
    "own-mount": lambda n: role_iri(n),
    "other-mount": lambda n: role_iri(n, mount="other_mount"),
    "many-canonical": _many_spelled(lambda d: d),
    "foreign-host": lambda n: (
        f"http://elsewhere.example{n['mount']}{ROLES}{n['role']}/"
    ),
    "other-scheme": lambda n: f"https://testserver{n['mount']}{ROLES}{n['role']}/",
    "host-case": lambda n: f"http://TESTSERVER{n['mount']}{ROLES}{n['role']}/",
    "non-role-url": lambda n: f"http://testserver{n['mount']}{RAS}{n['ra']}/",
    "example-url": lambda n: f"http://testserver{n['mount']}{EXAMPLES}{n['example']}/",
    "list-url": lambda n: f"http://testserver{n['mount']}{ROLES}",
    "missing-role": lambda n: role_iri(n, "missing_role"),
    "query": lambda n: role_iri(n) + "?x=1",
    "fragment": lambda n: role_iri(n) + "#x",
    "relative": lambda n: f"{n['mount']}{ROLES}{n['role']}/",
    "no-slash": lambda n: role_iri(n)[:-1],
    "underscore": _many_spelled(lambda d: f"{d[0]}_{d[1:]}"),
    "plus": _many_spelled(lambda d: f"+{d}"),
    "leading-zero": _many_spelled(lambda d: f"0{d}"),
    "spaces": _many_spelled(lambda d: f"%20{d}"),
    "number": lambda n: n["role"],
    "null": lambda n: None,
    "object": lambda n: {"url": role_iri(n)},
    "empty": lambda n: "",
    "not-a-url": lambda n: "not a url",
    "bad-port": lambda n: "http://testserver:99999/x/",
}

_USER_REFERENCES = {
    "urn": lambda n: user_iri(n),
    "missing": lambda n: f"urn:scoped-rbac:user:{n['other'] + 1000}",
    "leading-zero": lambda n: f"urn:scoped-rbac:user:0{n['other']}",
    "plus": lambda n: f"urn:scoped-rbac:user:+{n['other']}",
    "not-a-pk": lambda n: "urn:scoped-rbac:user:x",
    "empty-pk": lambda n: "urn:scoped-rbac:user:",
    "url": lambda n: f"http://testserver{n['mount']}users/{n['other']}/",
    "number": lambda n: n["other"],
    "null": lambda n: None,
    "list": lambda n: [user_iri(n)],
}

_ra_creator = world(A=EDIT)
for name, reference in _ROLE_REFERENCES.items():
    case(f"ra-create-role-{name}", _ra_creator, "POST", RAS, _ra_body(role=reference))
    case(
        f"ra-patch-role-{name}",
        _ra_creator,
        "PATCH",
        RAS + "{ra}/",
        lambda n, reference=reference: {"role": reference(n)},
        if_match("ra"),
    )
for name, reference in _USER_REFERENCES.items():
    case(f"ra-create-user-{name}", _ra_creator, "POST", RAS, _ra_body(user=reference))
    case(
        f"ra-put-user-{name}",
        _ra_creator,
        "PUT",
        RAS + "{ra}/",
        _ra_body(user=reference),
        if_match("ra"),
    )
case(
    "ra-create-both-bad",
    _ra_creator,
    "POST",
    RAS,
    _ra_body(role=lambda n: "x", user=lambda n: "y"),
)


# Invalid bodies (P3-8): types, missing fields, non-object bodies.

_ROLE_BODIES = {
    "definition-list": {"rbac_context": "A", "definition": []},
    "definition-string": {"rbac_context": "A", "definition": "x"},
    "definition-null": {"rbac_context": "A", "definition": None},
    "definition-number": {"rbac_context": "A", "definition": 1},
    "definition-missing": {"rbac_context": "A"},
    "definition-empty": {"rbac_context": "A", "definition": {}},
    "definition-nested": {"rbac_context": "A", "definition": {"a": {"b": [1, None]}}},
    # Not policies: a 400 (they would 500 every request of the role's holders).
    "definition-action-number": {"rbac_context": "A", "definition": {"http.GET": 5}},
    "definition-action-list-number": {
        "rbac_context": "A",
        "definition": {"http.GET": [5]},
    },
    "definition-resource-null": {
        "rbac_context": "A",
        "definition": {"http.GET": {"thing": None}},
    },
    # Conditions that cannot be evaluated: a 400 too.
    "definition-cel-syntax": {
        "rbac_context": "A",
        "definition": {"http.GET": {"thing": {"condition": "name =="}}},
    },
    "definition-cel-not-a-string": {
        "rbac_context": "A",
        "definition": {"http.GET": {"thing": {"condition": 5}}},
    },
    "definition-condition-in-resource-list": {
        "rbac_context": "A",
        "definition": {"http.GET": {"thing": [{"condition": "name == 'a'"}]}},
    },
    "definition-unknown-operator": {
        "rbac_context": "A",
        "definition": {"http.GET": {"thing": {"condition": {"operator": "nope"}}}},
    },
    "context-number": {"rbac_context": 5, "definition": {}},
    "context-float": {"rbac_context": 1.5, "definition": {}},
    "context-bool": {"rbac_context": True, "definition": {}},
    "context-null": {"rbac_context": None, "definition": {}},
    "context-list": {"rbac_context": ["A"], "definition": {}},
    "context-object": {"rbac_context": {"a": 1}, "definition": {}},
    "context-blank": {"rbac_context": "", "definition": {}},
    "context-spaces": {"rbac_context": "  A  ", "definition": {}},
    "context-too-long": {"rbac_context": "A" * 2049, "definition": {}},
    "context-max-length": {"rbac_context": "A" * 2048, "definition": {}},
    "context-nul": {"rbac_context": "A\x00", "definition": {}},
    "context-too-long-nul": {"rbac_context": "A" * 2049 + "\x00", "definition": {}},
    "context-missing": {"definition": {}},
    "unknown-field": {"rbac_context": "A", "definition": {}, "extra": 1},
    "url-given": {"rbac_context": "A", "definition": {}, "url": "http://x/"},
    "everything-wrong": {"rbac_context": None, "definition": "x", "url": 5},
    "empty-object": {},
    "list": [],
    "list-of-object": [{"rbac_context": "A", "definition": {}}],
    "string": "x",
    "null": None,
    "number": 1,
    "true": True,
}

_EXAMPLE_BODIES = {
    "name-missing": {"rbac_context": "A"},
    "name-blank": {"rbac_context": "A", "name": ""},
    "name-spaces": {"rbac_context": "A", "name": "   "},
    "name-null": {"rbac_context": "A", "name": None},
    "name-number": {"rbac_context": "A", "name": 5},
    "name-bool": {"rbac_context": "A", "name": False},
    "name-too-long": {"rbac_context": "A", "name": "n" * 129},
    "name-list": {"rbac_context": "A", "name": ["n"]},
    "context-missing": {"name": "n"},
    "context-number": {"rbac_context": 7, "name": "n"},
    "list": [],
    "string": "x",
    "null": None,
}

_RA_BODIES = {
    "empty-object": {},
    "context-only": {"rbac_context": "A"},
    "context-null": {"rbac_context": None},
    "list": [],
    "null": None,
}


# Sent as raw JSON text: a JSON `null` body is "null" (json=None sends no body).
def _raw_json(value):
    return jsonlib.dumps(value)


for resource, bodies in (
    (RESOURCES[0], _ROLE_BODIES),
    (RESOURCES[2], _EXAMPLE_BODIES),
    (RESOURCES[1], _RA_BODIES),
):
    # Granted in "A" and "": the request-level check sees the raw body's context
    # first. Granted in any context ("*"): every body reaches validation.
    for scope, editor in (
        ("", world(A=EDIT, **{"": EDIT})),
        ("anywhere-", world(**{"*": EDIT})),
    ):
        for name, value in bodies.items():
            for method, path, headers in (
                ("POST", resource.list_path, None),
                ("PUT", resource.item(), if_match(resource.row)),
                ("PATCH", resource.item(), if_match(resource.row)),
            ):
                case(
                    f"{resource.name}-{method.lower()}-{scope}body-{name}",
                    editor,
                    method,
                    path,
                    content=_raw_json(value),
                    content_type="application/json",
                    headers=headers,
                )


# Non-ASCII text (and U+2028, which DRF escapes in JSON)

_UNICODE = "na\u00efve \u2603 \u2028 \U0001f600"
case(
    "role-create-unicode",
    world(**{"\u00c4": EDIT}),
    "POST",
    ROLES,
    {"rbac_context": "\u00c4", "definition": {"http.GET": [_UNICODE]}},
)
case(
    "example-create-unicode",
    world(A=EDIT),
    "POST",
    EXAMPLES,
    {"rbac_context": "A", "name": _UNICODE},
)
case(
    "example-create-unicode-error",
    world(A=EDIT),
    "POST",
    EXAMPLES,
    {"rbac_context": "A", "name": _UNICODE * 30},
)


def _unicode_example(user):
    names = world(A=READ)(user)
    names["unicode"] = ExampleAccessControlledModel.objects.create(
        name=_UNICODE, rbac_context="A"
    ).pk
    return names


case("example-get-unicode", _unicode_example, "GET", EXAMPLES + "{unicode}/")
case("example-list-unicode", _unicode_example, "GET", EXAMPLES)


# A writable primary key (tests/writable_pk_example.py): an update that changes
# it is a 400, rolled back.

PKS = "example/example-uuid-pk-models/"
UUID_PK = ExampleUuidPkModel.resource_type.iri
MINE = "00000000-0000-4000-8000-000000000001"
VICTIM = "00000000-0000-4000-8000-000000000002"
FRESH = "00000000-0000-4000-8000-000000000003"


def _pk_world(user):
    grant(user, everywhere(*METHODS, types=[UUID_PK]), "A")
    ExampleUuidPkModel.objects.create(id=MINE, name="mine", rbac_context="A")
    ExampleUuidPkModel.objects.create(id=VICTIM, name="victim", rbac_context="B")
    return {}


for method in ("PUT", "PATCH"):
    m = method.lower()
    for name, pk in (("victim", VICTIM), ("fresh", FRESH), ("same", MINE)):
        case(
            f"pk-{m}-to-{name}",
            _pk_world,
            method,
            f"{PKS}{MINE}/",
            {"id": pk, "name": "x", "rbac_context": "A"},
        )
    case(f"pk-{m}-without-pk", _pk_world, method, f"{PKS}{MINE}/", {"name": "x"})
    case(f"pk-{m}-hidden", _pk_world, method, f"{PKS}{VICTIM}/", {"name": "x"})
case("pk-get", _pk_world, "GET", f"{PKS}{MINE}/")
case("pk-get-hidden", _pk_world, "GET", f"{PKS}{VICTIM}/")
case("pk-get-malformed", _pk_world, "GET", f"{PKS}not-a-uuid/")
case("pk-delete", _pk_world, "DELETE", f"{PKS}{MINE}/")
case("pk-list", _pk_world, "GET", PKS)
case("pk-create-with-pk", _pk_world, "POST", PKS, {"id": FRESH, "rbac_context": "A"})
case("pk-create-without-pk", _pk_world, "POST", PKS, {"rbac_context": "A"})


# A default manager that hides rows (tests/undeleted_example.py): a row it hides
# is missing to the detail requests (404, as a missing one) as to the list.

UNDELETED = "example/example-undeleted-models/"
UNDELETED_IRI = ExampleUndeletedModel.resource_type.iri
KEPT = "00000000-0000-4000-8000-000000000011"
DELETED = "00000000-0000-4000-8000-000000000012"
NO_ROW = "00000000-0000-4000-8000-000000000013"


def _undeleted_world(user):
    grant(user, everywhere(*METHODS, types=[UNDELETED_IRI]), "A")
    ExampleUndeletedModel.objects.create(id=KEPT, name="kept", rbac_context="A")
    ExampleUndeletedModel.objects.create(id=DELETED, name="deleted", rbac_context="A")
    return {}


case("undeleted-list", _undeleted_world, "GET", UNDELETED)
case("undeleted-get", _undeleted_world, "GET", f"{UNDELETED}{KEPT}/")
for method, body in (
    ("GET", None),
    ("HEAD", None),
    ("PUT", {"name": "x", "rbac_context": "A"}),
    ("PATCH", {"name": "x"}),
    ("DELETE", None),
):
    m = method.lower()
    for kind, pk in (("hidden", DELETED), ("missing", NO_ROW)):
        case(
            f"undeleted-{m}-{kind}", _undeleted_world, method, f"{UNDELETED}{pk}/", body
        )
        if method not in ("GET", "HEAD"):
            case(
                f"undeleted-{m}-{kind}-if-match-star",
                _undeleted_world,
                method,
                f"{UNDELETED}{pk}/",
                body,
                lambda n: {"If-Match": "*"},
            )


case(
    "ra-create-both-bad-reversed",
    _ra_creator,
    "POST",
    RAS,
    lambda n: {"role": "x", "rbac_context": "A", "user": "y"},
)


# A write that hides the row it saves: committed, a 200 without validators in
# both (the read back after the write finds nothing).
case(
    "undeleted-patch-to-deleted",
    _undeleted_world,
    "PATCH",
    f"{UNDELETED}{KEPT}/",
    {"name": "deleted"},
    lambda n: {"If-Match": "*"},
)


# Hidden vs missing pairs: identical within each front end, and across them.
_IDS = {c.id for c in CASES}
HIDDEN_PAIRS = [
    (c.id, c.id.replace("-hidden", "-missing"))
    for c in CASES
    if "-hidden" in c.id and c.id.replace("-hidden", "-missing") in _IDS
]

# A multi-context resource (tests/multi_example.py): its contexts_from names the
# contexts a body writes (any one allowed suffices), and a list body writes the
# union of its objects' (a non-object item writes none). Both front ends answer
# a list or non-object body alike, never a 500.
MULTIS = "example/example-with-multiple-contexts/"
_MULTI = "rbac.ExampleWithMultipleContexts"


def _multi(*contexts):
    def setup(user):
        names = world()(user)
        for context in contexts:
            grant(user, {"http.POST": [_MULTI], "http.GET": [_MULTI]}, context)
        return names

    return setup


for label, raw in (
    ("object-a", '{"context_1": "A", "context_2": "A"}'),
    ("object-a-b", '{"context_1": "A", "context_2": "B"}'),
    ("object-b", '{"context_1": "B"}'),
    ("object-empty", "{}"),
    ("list-number", "[1]"),
    ("list-empty", "[]"),
    ("list-empty-object", "[{}]"),
    ("list-b", '[{"context_1": "B"}]'),
    ("list-a", '[{"context_1": "A"}]'),
    ("list-a-and-b", '[{"context_1": "A"}, {"context_2": "B"}]'),
    ("list-mixed", '[1, {"context_1": "A"}, "x", null]'),
    ("string", '"x"'),
    ("null", "null"),
):
    for grants_label, setup in (
        ("in-a", _multi("A")),
        ("in-a-and-empty", _multi("A", "")),
    ):
        case(
            f"multi-post-{label}-{grants_label}",
            setup,
            "POST",
            MULTIS,
            content=raw,
            content_type="application/json",
        )


# Reads of the multi-context resource, which has no rbac_context column: lists
# and detail lookups are scoped per object (any one of its contexts suffices),
# the conditional-list cap applying to lists. Never a 500.
def _multi_rows(*grants):
    def setup(user):
        names = world()(user)
        for context, definition in grants:
            grant(user, definition, context)
        from ..models import ExampleWithMultipleContexts

        for key, (one, two) in {
            "multi_ab": ("A", "B"),
            "multi_cd": ("C", "D"),
            "multi_a0": ("A", ""),
        }.items():
            names[key] = ExampleWithMultipleContexts.objects.create(
                context_1=one, context_2=two
            ).pk
        return names

    return setup


_READ_MULTI = {"http.GET": [_MULTI, f"{_MULTI}/list"]}
for label, grants in (
    ("in-a", [("A", _READ_MULTI)]),
    ("in-b", [("B", _READ_MULTI)]),
    ("anywhere", [("*", _READ_MULTI)]),
    ("none", []),
):
    case(f"multi-list-{label}", _multi_rows(*grants), "GET", MULTIS)
    for row in ("multi_ab", "multi_cd"):
        case(
            f"multi-get-{row}-{label}",
            _multi_rows(*grants),
            "GET",
            MULTIS + "{" + row + "}/",
        )
# Listed per object, every row counts against the cap (3 rows), outright
# grants included.
for cap, label in ((3, "at-limit"), (2, "over-limit")):
    case(
        f"multi-list-{label}",
        _multi_rows(("A", _READ_MULTI)),
        "GET",
        MULTIS,
        settings={"CONDITIONAL_LIST_MAX_ROWS": cap},
    )
_READ_MULTI_IF = {
    "http.GET": {
        _MULTI: {"condition": "context_2 != 'D'"},
        f"{_MULTI}/list": {"condition": "context_2 != 'D'"},
    }
}
for cap, label in ((3, "at-limit"), (2, "over-limit")):
    case(
        f"multi-list-conditional-{label}",
        _multi_rows(("A", _READ_MULTI_IF)),
        "GET",
        MULTIS,
        settings={"CONDITIONAL_LIST_MAX_ROWS": cap},
    )


# A resource type other than the model's (tests/aliased_example.py): every
# check, request or object, is on the view's (router's) type, never the
# object's ``resource_type``; an update answers with the object read back
# through the annotated queryset.
ALIASED = "example/aliased-examples/"
_ALIAS = "rbac.AliasedExample"
_MODEL = "rbac.ExampleAccessControlledModel"
for label, grants, method, row, body in (
    ("get", {"A": {"http.GET": [_ALIAS]}}, "GET", "example", None),
    ("get-model-type-only", {"A": {"http.GET": [_MODEL]}}, "GET", "example", None),
    ("list", {"A": {"http.GET": [f"{_ALIAS}/list"]}}, "GET", None, None),
    # Readable by the model's type only: hidden, not 403.
    (
        "delete-readable-as-model",
        {"A": {"http.GET": [_MODEL]}, "B": {"http.DELETE": [_ALIAS]}},
        "DELETE",
        "example",
        None,
    ),
    # Readable, deletable only as the model's type: 403.
    (
        "delete-deletable-as-model",
        {
            "A": {"http.GET": [_ALIAS], "http.DELETE": [_MODEL]},
            "B": {"http.DELETE": [_ALIAS]},
        },
        "DELETE",
        "example",
        None,
    ),
    (
        "patch",
        {"A": {"http.GET": [_ALIAS], "http.PATCH": [_ALIAS]}},
        "PATCH",
        "example",
        {"name": "renamed"},
    ),
    (
        "put",
        {"A": {"http.GET": [_ALIAS], "http.PUT": [_ALIAS]}},
        "PUT",
        "example",
        {"name": "renamed again", "rbac_context": "A"},
    ),
    (
        "post",
        {"A": {"http.GET": [_ALIAS], "http.POST": [_ALIAS]}},
        "POST",
        None,
        {"name": "created", "rbac_context": "A"},
    ),
):
    case(
        f"aliased-{label}",
        world(**grants),
        method,
        ALIASED + ("" if row is None else "{" + row + "}/"),
        json=body,
    )

# A model with an rbac_context column and a custom contexts_for (its folder's
# context; tests/folder_example.py): lists and detail requests decide by the
# same contexts, per object. The doc's column says "A", its folder moved to "B".
FOLDER_DOCS = "example/folder-docs/"
_FOLDER_DOC = "rbac.FolderDoc"
_READ_FOLDER_DOCS = {"http.GET": [_FOLDER_DOC, f"{_FOLDER_DOC}/list"]}


def _folder_docs(*contexts):
    def setup(user):
        names = world()(user)
        for context in contexts:
            grant(user, _READ_FOLDER_DOCS, context)
        from ..models import ExampleDerivedContextModel, ExampleFolder

        folder = ExampleFolder.objects.create(ctx="A")
        doc = ExampleDerivedContextModel.objects.create(name="moved", folder=folder)
        ExampleFolder.objects.filter(pk=folder.pk).update(ctx="B")
        names["folder_doc"] = doc.pk
        return names

    return setup


for label, contexts in (("in-a", ["A"]), ("in-b", ["B"])):
    case(f"folder-list-{label}", _folder_docs(*contexts), "GET", FOLDER_DOCS)
    case(
        f"folder-get-{label}",
        _folder_docs(*contexts),
        "GET",
        FOLDER_DOCS + "{folder_doc}/",
    )

# A method the path does not serve: DRF authenticates and throttles before its
# 405, and so does ninja (the path's operation's auth and throttles).
for method, path in (
    ("PATCH", EXAMPLES),
    ("PUT", EXAMPLES),
    ("DELETE", EXAMPLES),
    ("POST", EXAMPLES + "{example}/"),
):
    for throttled in (False, True):
        case(
            f"{'throttled-' if throttled else ''}not-allowed-{method.lower()}",
            world(A=EDIT),
            method,
            path,
            json={"name": "x", "rbac_context": "A"},
            throttled=throttled,
            throttle_wait=2 if throttled else None,
        )

# scoped-rbac's own DRF routes have no format suffixes and no API root, as
# ninja has none: 404 on both (an item's suffix: test_parity's
# test_no_format_suffix_on_scoped_rbac_items, through ninja's APPEND_SLASH).
for label, path in (
    ("list-json", "scoped-rbac/roles.json"),
    ("root", "scoped-rbac/"),
    ("root-json", "scoped-rbac/.json"),
):
    case(f"suffix-{label}", world(A=EDIT), "GET", path)
    case(f"suffix-{label}-anonymous", world(), "GET", path, who="anonymous")

CASES_BY_ID = {c.id: c for c in CASES}
assert len(CASES_BY_ID) == len(CASES), "case ids must be unique"
