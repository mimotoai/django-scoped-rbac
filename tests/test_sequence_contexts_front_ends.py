"""
#55 on both front ends: a ``contexts_from`` may name contexts in any sequence
(a string-like value being one context); a body whose contexts are nested
deeply is answered as any other (401, or 400 for a reserved context), not a
500; contexts in a cycle are refused; a context that is not a ``str`` names no
context (only a grant in every context reaches it); DRF and ninja answer alike.
"""

import json
import logging
from collections import UserString

import pytest
from django.test import Client
from django.urls import include, path
from django.utils.functional import SimpleLazyObject, lazystr
from django.utils.safestring import SafeString
from django.utils.translation import gettext_lazy
from ninja import NinjaAPI, Schema
from rest_framework import serializers
from scrudful.ninja import ScrudfulRouter

import scoped_rbac.urls
from scoped_rbac import access
from scoped_rbac.ninja import crud_router, detail_iri, install_error_handlers
from scoped_rbac.permissions import IsAuthorized
from scoped_rbac.rest import AccessControlledModelViewSet
from scoped_rbac.serializers import DetailIRIField

from . import urls as test_urls
from .deadline import deadline
from .helpers import EXAMPLE, grant, granted
from .models import ExampleAccessControlledModel, ExampleFolder
from .sequences import Contexts, Endless, Text, Unreadable
from .worked_example import (
    SCHEMA,
    ExampleIn,
    WorkedExampleSerializer,
    WorkedExampleViewSet,
    example_etag,
    example_modified,
)

pytestmark = [pytest.mark.urls(__name__), pytest.mark.django_db]

FRONT_ENDS = ["drf", "ninja"]

# A resource served by both front ends whose contexts_from a test sets.

HOOK = {"contexts_from": access.body_contexts}


def hooked_contexts_from(body):
    return HOOK["contexts_from"](body)


class HookedSerializer(WorkedExampleSerializer):
    url = DetailIRIField("seqexample-detail")
    contexts_from = staticmethod(hooked_contexts_from)


class HookedViewSet(WorkedExampleViewSet):
    serializer_class = HookedSerializer


# The same resource whose objects' contexts (contexts_for) a test sets.

OBJECTS = {"contexts_for": lambda obj: [obj.rbac_context]}


def hooked_contexts_for(obj):
    return OBJECTS["contexts_for"](obj)


class ObjectsIsAuthorized(IsAuthorized):
    def contexts_for(self, obj):
        return hooked_contexts_for(obj)


class ObjectsSerializer(WorkedExampleSerializer):
    url = DetailIRIField("seqobject-detail")


class ObjectsViewSet(WorkedExampleViewSet):
    serializer_class = ObjectsSerializer
    permission_classes = [ObjectsIsAuthorized]


# Folders whose contexts are their primary keys (ints), named "folder:<pk>"
# in roles by an IsAuthorized of your own (its has_context_permission).

FOLDER = "rbac.ExampleFolder"


class FolderSerializer(serializers.ModelSerializer):
    class Meta:
        model = ExampleFolder
        fields = ["id", "ctx"]


class ByFolderPk(IsAuthorized):
    def contexts_for(self, obj):
        return [obj.pk]

    def has_context_permission(self, request, view, obj, context):
        return super().has_context_permission(request, view, obj, f"folder:{context}")


class FolderViewSet(AccessControlledModelViewSet):
    queryset = ExampleFolder.objects.order_by("pk")
    serializer_class = FolderSerializer
    permission_classes = [ByFolderPk]
    resource_type_iri = FOLDER


drf_router = scoped_rbac.urls.OpenRouter()
drf_router.register(r"examples", HookedViewSet, basename="seqexample")
drf_router.register(r"objects", ObjectsViewSet, basename="seqobject")
drf_router.register(r"folders", FolderViewSet, basename="seqfolder")


class HookedOut(Schema):
    url: str
    rbac_context: str
    name: str

    @staticmethod
    def resolve_url(obj, context):
        return detail_iri(context["request"], "seq-example-detail", obj.pk)


api = NinjaAPI(
    urls_namespace="test-sequence-contexts",
    default_router=ScrudfulRouter(),
    docs_url=None,
)
api.add_router(
    "examples/",
    crud_router(
        model=ExampleAccessControlledModel,
        iri=EXAMPLE,
        schema_in=ExampleIn,
        schema_out=HookedOut,
        contexts_from=hooked_contexts_from,
        queryset=ExampleAccessControlledModel.objects.order_by("pk"),
        url_name="seq-example-detail",
        etag_func=example_etag,
        last_modified_func=example_modified,
        schema=SCHEMA,
    ),
)


class ObjectsOut(Schema):
    url: str
    rbac_context: str
    name: str

    @staticmethod
    def resolve_url(obj, context):
        return detail_iri(context["request"], "seq-object-detail", obj.pk)


api.add_router(
    "objects/",
    crud_router(
        model=ExampleAccessControlledModel,
        iri=EXAMPLE,
        schema_in=ExampleIn,
        schema_out=ObjectsOut,
        contexts_for=hooked_contexts_for,
        queryset=ExampleAccessControlledModel.objects.order_by("pk"),
        url_name="seq-object-detail",
        etag_func=example_etag,
        last_modified_func=example_modified,
        schema=SCHEMA,
    ),
)
install_error_handlers(api)

urlpatterns = [
    *test_urls.urlpatterns,
    path("seq/drf/", include(drf_router.urls)),
    path("seq/ninja/", api.urls),
]

HOOKED = {"drf": "/seq/drf/examples/", "ninja": "/seq/ninja/examples/"}
OBJECTS_URL = {"drf": "/seq/drf/objects/", "ninja": "/seq/ninja/objects/"}


@pytest.fixture
def hook(monkeypatch):
    def set_hook(contexts_from):
        monkeypatch.setitem(HOOK, "contexts_from", contexts_from)

    return set_hook


def send(user, method, url, body=None, **headers):
    client = Client()
    if user is not None:
        client.force_login(user)
    kwargs = {"headers": headers}
    if body is not None:
        kwargs["data"] = json.dumps(body)
        kwargs["content_type"] = "application/json"
    return client.generic(method, url, **kwargs)


def stored_examples():
    return sorted(
        (e.rbac_context, e.name) for e in ExampleAccessControlledModel.objects.all()
    )


# Contexts in any sequence.


@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_a_contexts_from_may_name_contexts_in_any_sequence(user, hook, front_end):
    # Any one of the contexts named suffices: "A".
    grant(user, {"http.POST": [EXAMPLE]}, "A")
    hook(lambda body: Contexts(["B", Contexts(["A"])]))

    response = send(user, "POST", HOOKED[front_end], {"rbac_context": "A", "name": "x"})

    assert response.status_code == 201, response.content
    assert stored_examples() == [("A", "x")]


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.parametrize(
    "make, status",
    [
        pytest.param(lambda: SafeString("A"), 201, id="SafeString-A"),
        pytest.param(lambda: SafeString("AB"), 403, id="SafeString-AB"),
        pytest.param(lambda: UserString("AB"), 403, id="UserString-AB"),
        pytest.param(lambda: lazystr("AB"), 403, id="lazystr-AB"),
        pytest.param(lambda: [lazystr("AB")], 403, id="lazystr-AB-listed"),
    ],
)
def test_a_string_like_context_returned_is_one_context(
    user, hook, front_end, make, status
):
    # "AB" is one context (not "A" and "B"), granted in neither.
    grant(user, {"http.POST": [EXAMPLE]}, "A")
    grant(user, {"http.POST": [EXAMPLE]}, "B")
    hook(lambda body: make())

    response = send(user, "POST", HOOKED[front_end], {"rbac_context": "A", "name": "x"})

    assert response.status_code == status, response.content


@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_a_nested_value_of_a_repeated_rbac_context_is_refused(user, front_end):
    grant(user, {"http.POST": [EXAMPLE]}, "A", "B")

    response = send(
        user, "POST", HOOKED[front_end], {"rbac_context": ["A", ["B"]], "name": "x"}
    )

    assert response.status_code == 400, response.content
    assert response.json()["errors"].keys() == {"rbac_context"}
    assert stored_examples() == []


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.parametrize(
    "granted, status", [(("A",), 403), (("A", "B"), 400)], ids=["A", "A-and-B"]
)
def test_a_repeated_rbac_context_needs_each_of_its_values(
    user, front_end, granted, status
):
    # With both, the check passes; the list is then not a valid column (400).
    grant(user, {"http.POST": [EXAMPLE]}, *granted)

    response = send(
        user, "POST", HOOKED[front_end], {"rbac_context": ["A", "B"], "name": "x"}
    )

    assert response.status_code == status, response.content
    assert stored_examples() == []


def test_both_front_ends_give_a_list_body_to_contexts_from(user, hook):
    # A PUT's list body reaches contexts_from as the list (ninja's rbac_load
    # reads it through _contexts_content), on both front ends alike.
    grant(user, {m: [EXAMPLE] for m in ("http.GET", "http.PUT")}, "A")
    seen = {}
    each = access.contexts_of_each(access.body_contexts)
    obj = ExampleAccessControlledModel.objects.create(name="a", rbac_context="A")
    statuses = {}
    for front_end in FRONT_ENDS:
        hook(
            lambda body, f=front_end: seen.setdefault(f, []).append(body) or each(body)
        )
        response = send(
            user,
            "PUT",
            f"{HOOKED[front_end]}{obj.pk}/",
            [{"rbac_context": "A", "name": "x"}],
            **{"If-Match": "*"},
        )
        statuses[front_end] = response.status_code

    assert statuses == {"drf": 400, "ninja": 400}
    for front_end in FRONT_ENDS:
        assert seen[front_end]
        assert all(
            body == [{"rbac_context": "A", "name": "x"}] for body in seen[front_end]
        )


# Contexts in a cycle are refused; contexts nested deeply are answered.


@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_contexts_in_a_cycle_are_refused(user, hook, front_end):
    grant(user, {"http.POST": [EXAMPLE]}, "A")

    def cyclic(body):
        contexts = ["A"]
        contexts.append(contexts)
        return contexts

    hook(cyclic)

    with deadline(5):
        response = send(
            user, "POST", HOOKED[front_end], {"rbac_context": "A", "name": "x"}
        )

    assert response.status_code == 403, response.content
    assert stored_examples() == []


DEPTH = 3000


def _nested_body(context, depth):
    """The JSON text of a body whose rbac_context is `context` in `depth`
    nested arrays (made as text: json.dumps recurses)."""
    nested = "[" * depth + json.dumps(context) + "]" * depth
    return '{"rbac_context": ' + nested + ', "name": "x"}'


def _json_reads(depth):
    """Whether this Python's json.loads reads arrays nested `depth` deep (3.12
    and later read thousands; 3.11 fewer than 1000)."""
    try:
        json.loads(_nested_body("A", depth))
    except RecursionError:
        return False
    return True


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.parametrize(
    "context, status, code",
    [("A", 400, "invalid"), ("__x", 400, "reserved_rbac_context")],
)
def test_a_deeply_nested_rbac_context_is_answered(front_end, context, status, code):
    # Nothing crashes: "A" in nested arrays is refused (an array names no
    # context, 400 before any grant, for the anonymous user too); "__x"
    # (reserved) shows the contexts are read at depth.
    # Where json.loads cannot read the body (Python 3.11), both front ends
    # refuse it as a parse_error first (as on master).
    if not _json_reads(DEPTH):
        status, code = 400, "parse_error"
    with deadline(10):
        response = Client().generic(
            "POST",
            HOOKED[front_end],
            _nested_body(context, DEPTH),
            content_type="application/json",
        )

    assert response.status_code == status, response.content
    assert response.json()["code"] == code
    assert stored_examples() == []


# A body of contexts sharing one hash is answered in linear time.


@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_contexts_of_one_hash_are_answered_in_linear_time(front_end):
    colliding = [1 + k * (2**61 - 1) for k in range(1, 32_001)]

    with deadline(10):
        response = send(
            None, "POST", HOOKED[front_end], {"rbac_context": colliding, "name": "x"}
        )

    assert response.status_code == 401, response.content


# A reserved context a contexts_from returns is refused (400), however nested.

RESERVED_FORMS = [
    pytest.param(lambda name: name, id="bare"),
    pytest.param(lambda name: [name], id="listed"),
    pytest.param(lambda name: Contexts([Contexts([name])]), id="nested"),
]


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.parametrize("form", RESERVED_FORMS)
@pytest.mark.parametrize("name", ["__SOME_CONTEXT__", "*"])
def test_a_reserved_context_returned_is_refused(user, hook, front_end, form, name):
    grant(user, {"http.POST": [EXAMPLE]}, "A")
    hook(lambda body: form(body["project"]))

    response = send(
        user,
        "POST",
        HOOKED[front_end],
        {"rbac_context": "A", "name": "x", "project": name},
    )

    assert response.status_code == 400, response.content
    assert response.json()["code"] == "reserved_rbac_context"
    assert stored_examples() == []


@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_a_bytes_context_is_granted_nowhere(user, hook, front_end):
    # Not reserved (no policy holds a bytes context): refused as ungranted.
    grant(user, {"http.POST": [EXAMPLE]}, "A")
    hook(lambda body: [b"__x"])

    response = send(user, "POST", HOOKED[front_end], {"rbac_context": "A", "name": "x"})

    assert response.status_code == 403, response.content


# Contexts that cannot be read to the end are refused (403), not read without
# end or answered with a 500.


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.parametrize("named", ["endless", "unreadable"])
def test_contexts_that_cannot_be_read_to_the_end_are_refused(
    user, hook, front_end, named
):
    grant(user, {"http.POST": [EXAMPLE]}, "A")
    made = {"endless": Endless, "unreadable": Unreadable}[named]
    hook(lambda body: ["B", made()])

    with deadline(10):
        response = send(
            user, "POST", HOOKED[front_end], {"rbac_context": "A", "name": "x"}
        )

    assert response.status_code == 403, response.content
    assert stored_examples() == []


# A context returned that is not a str (a lazy string, a UserString, an object
# passing as a str, a string-like value of your own, bytes, a number) names no
# context: it is not reserved (400), and only a grant in every context ("*")
# reaches it.

#: Contexts a contexts_from or contexts_for of your own may return that are
#: not a str, by what each would stand for read as a name.
NOT_A_STR_RETURNED = [
    pytest.param(lambda: lazystr("A"), id="lazystr-A"),
    pytest.param(lambda: lazystr("__SOME_CONTEXT__"), id="lazystr-__SOME_CONTEXT__"),
    pytest.param(lambda: lazystr("*"), id="lazystr-*"),
    pytest.param(lambda: gettext_lazy("A"), id="gettext_lazy-A"),
    pytest.param(lambda: gettext_lazy("__x"), id="gettext_lazy-__x"),
    pytest.param(lambda: UserString("A"), id="UserString-A"),
    pytest.param(
        lambda: UserString("__SOME_CONTEXT__"), id="UserString-__SOME_CONTEXT__"
    ),
    pytest.param(lambda: UserString("*"), id="UserString-*"),
    pytest.param(lambda: SimpleLazyObject(lambda: "A"), id="SimpleLazyObject-A"),
    pytest.param(
        lambda: SimpleLazyObject(lambda: "__SOME_CONTEXT__"),
        id="SimpleLazyObject-__SOME_CONTEXT__",
    ),
    pytest.param(lambda: Text("A"), id="sequence-hashing-and-comparing-as-A"),
    pytest.param(
        lambda: Text("__SOME_CONTEXT__"),
        id="sequence-hashing-and-comparing-as-__SOME_CONTEXT__",
    ),
    pytest.param(lambda: b"A", id="bytes-A"),
    pytest.param(lambda: 5, id="int-5"),
    pytest.param(lambda: 1.5, id="float-1.5"),
    pytest.param(lambda: True, id="bool-True"),
    pytest.param(lambda: object(), id="object"),
]

NOT_A_STR_FORMS = [
    pytest.param(lambda value: value, id="bare"),
    pytest.param(lambda value: [value], id="listed"),
    pytest.param(lambda value: Contexts([[value]]), id="nested"),
]

#: The values tried in every form; the others, bare.
IN_EVERY_FORM = {"lazystr-__SOME_CONTEXT__", "sequence-hashing-and-comparing-as-A"}

NOT_A_STR_RETURNED_IN_FORMS = [
    pytest.param(make.values[0], form.values[0], id=f"{make.id}-{form.id}")
    for make in NOT_A_STR_RETURNED
    for form in NOT_A_STR_FORMS
    if make.id in IN_EVERY_FORM or form.id == "bare"
]


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.parametrize("everywhere", [False, True], ids=["in-names", "everywhere"])
@pytest.mark.parametrize("make, form", NOT_A_STR_RETURNED_IN_FORMS)
def test_a_context_returned_that_is_not_a_str_names_no_context(
    user, hook, front_end, everywhere, form, make
):
    granted(user, {"http.POST": [EXAMPLE]}, everywhere)
    hook(lambda body: form(make()))

    response = send(user, "POST", HOOKED[front_end], {"rbac_context": "A", "name": "x"})

    assert response.status_code == (201 if everywhere else 403), response.content
    assert stored_examples() == ([("A", "x")] if everywhere else [])


@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_a_writable_memoryview_named_bare_is_refused(user, hook, front_end):
    # Unhashable: it names no context (403, not a 500).
    grant(user, {"http.POST": [EXAMPLE]}, "A")
    hook(lambda body: memoryview(bytearray(b"A")))

    response = send(user, "POST", HOOKED[front_end], {"rbac_context": "A", "name": "x"})

    assert response.status_code == 403, response.content


# A contexts_from returning contexts that cannot be read is refused (403).


@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_a_contexts_from_returning_unreadable_contexts_is_refused(
    user, hook, front_end
):
    grant(user, {"http.POST": [EXAMPLE]}, "A")
    hook(lambda body: Unreadable())

    response = send(user, "POST", HOOKED[front_end], {"rbac_context": "A", "name": "x"})

    assert response.status_code == 403, response.content
    assert stored_examples() == []


# An object's contexts (contexts_for) are read as names too.


@pytest.fixture
def objects_hook(monkeypatch):
    def set_hook(contexts_for):
        monkeypatch.setitem(OBJECTS, "contexts_for", contexts_for)

    return set_hook


@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_an_objects_string_like_context_of_your_own_names_no_context(
    user, objects_hook, front_end
):
    grant(user, {"http.GET": [EXAMPLE, f"{EXAMPLE}/list"]}, "A")
    named = ExampleAccessControlledModel.objects.create(name="x", rbac_context="A")
    ExampleAccessControlledModel.objects.create(name="y", rbac_context="A")
    objects_hook(lambda o: [Text(o.rbac_context) if o.name == "x" else o.rbac_context])

    detail = send(user, "GET", f"{OBJECTS_URL[front_end]}{named.pk}/")
    listed = send(user, "GET", OBJECTS_URL[front_end])

    assert detail.status_code == 404, detail.content
    assert listed.status_code == 200, listed.content
    assert [item["content"]["name"] for item in listed.json()["content"]] == ["y"]


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.parametrize(
    "reserved",
    [
        pytest.param(lambda: [["__x"]], id="nested"),
        pytest.param(lambda: ["__SOME_CONTEXT__"], id="some-context"),
    ],
)
def test_a_reserved_context_an_object_ends_up_in_is_refused(
    user, objects_hook, front_end, reserved
):
    grant(user, {"http.POST": [EXAMPLE], "http.GET": [EXAMPLE]}, "A")
    objects_hook(lambda o: [o.rbac_context, *reserved()])

    response = send(
        user, "POST", OBJECTS_URL[front_end], {"rbac_context": "A", "name": "x"}
    )

    assert response.status_code == 400, response.content
    assert response.json()["code"] == "reserved_rbac_context"
    assert stored_examples() == []


def test_has_context_permission_gets_the_contexts_given(user):
    # An IsAuthorized of your own naming the contexts its contexts_for gives
    # (ints) in its has_context_permission, as on master.
    folder = ExampleFolder.objects.create(ctx="x")
    grant(user, {"http.GET": [FOLDER]}, f"folder:{folder.pk}")

    response = send(user, "GET", f"/seq/drf/folders/{folder.pk}/")

    assert response.status_code == 200, response.content


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.parametrize("everywhere", [False, True], ids=["in-names", "everywhere"])
@pytest.mark.parametrize("make", NOT_A_STR_RETURNED)
def test_an_objects_context_that_is_not_a_str_names_no_context(
    user, objects_hook, front_end, everywhere, make
):
    # In detail requests and lists (filtered per object) alike.
    granted(user, {"http.GET": [EXAMPLE, f"{EXAMPLE}/list"]}, everywhere)
    named = ExampleAccessControlledModel.objects.create(name="x", rbac_context="A")
    ExampleAccessControlledModel.objects.create(name="y", rbac_context="A")
    objects_hook(lambda o: [make()] if o.name == "x" else [o.rbac_context])

    detail = send(user, "GET", f"{OBJECTS_URL[front_end]}{named.pk}/")
    listed = send(user, "GET", OBJECTS_URL[front_end])

    assert detail.status_code == (200 if everywhere else 404), detail.content
    assert listed.status_code == 200, listed.content
    names = [item["content"]["name"] for item in listed.json()["content"]]
    assert names == (["x", "y"] if everywhere else ["y"])


@pytest.mark.parametrize("everywhere", [False, True], ids=["in-names", "everywhere"])
@pytest.mark.parametrize("make", NOT_A_STR_RETURNED)
def test_has_context_permission_gets_a_context_that_is_not_a_str_as_given(
    user, objects_hook, monkeypatch, everywhere, make
):
    # As on master: an IsAuthorized of your own may name the contexts its
    # contexts_for gives; the default one finds no grant in "A" for them.
    granted(user, {"http.GET": [EXAMPLE]}, everywhere)
    obj = ExampleAccessControlledModel.objects.create(name="x", rbac_context="A")
    given = make()
    objects_hook(lambda o: [given])
    received = []
    has_context_permission = ObjectsIsAuthorized.has_context_permission

    def recording(self, request, view, obj, context):
        received.append(context)
        return has_context_permission(self, request, view, obj, context)

    monkeypatch.setattr(ObjectsIsAuthorized, "has_context_permission", recording)

    response = send(user, "GET", f"{OBJECTS_URL['drf']}{obj.pk}/")

    assert response.status_code == (200 if everywhere else 404), response.content
    assert received and all(context is given for context in received)


# A type of context that is not a str is logged once per process, whatever
# the request: a client cannot flood the log.


def _logged(caplog):
    return [
        r
        for r in caplog.records
        if r.name == "scoped_rbac.access" and "is not a str" in r.getMessage()
    ]


def _types_logged(caplog):
    return [tuple(r.args[:2]) for r in _logged(caplog)]


def _logged_on_both(caplog, request):
    """The types of context logged by `request(front_end)` on each front end,
    each as the first request of a process (none logged before it)."""
    logged = {}
    for front_end in FRONT_ENDS:
        access._LOGGED_TYPES.clear()
        caplog.clear()
        with caplog.at_level(logging.WARNING, logger="scoped_rbac.access"):
            request(front_end)
        logged[front_end] = _types_logged(caplog)
    return logged


def _alike(logged):
    """`logged` as both front ends log it."""
    return {front_end: logged for front_end in FRONT_ENDS}


INT, FLOAT, BOOL, DICT = (
    ("builtins", "int"),
    ("builtins", "float"),
    ("builtins", "bool"),
    ("builtins", "dict"),
)


@pytest.mark.parametrize(
    "method, logged",
    [
        pytest.param("POST", [INT], id="POST"),
        pytest.param("PUT", [INT], id="PUT"),
        # A PATCH's body names no context it is checked in.
        pytest.param("PATCH", [], id="PATCH"),
    ],
)
def test_an_anonymous_body_of_many_numbers_logs_their_type_once(method, logged, caplog):
    obj = ExampleAccessControlledModel.objects.create(name="x", rbac_context="A")

    def request(front_end):
        url = HOOKED[front_end] + ("" if method == "POST" else f"{obj.pk}/")
        body = {"rbac_context": [0] * 1000, "name": "x"}
        response = send(None, method, url, body)
        assert response.status_code == 401, response.content

    assert _logged_on_both(caplog, request) == _alike(logged)


@pytest.mark.parametrize("request_kind", ["detail", "write", "list"])
def test_requests_log_a_type_once_alike_on_both_front_ends(
    user, hook, objects_hook, request_kind, caplog
):
    grant(user, {"http.POST": [EXAMPLE], "http.GET": [EXAMPLE, f"{EXAMPLE}/list"]}, "Z")
    obj = ExampleAccessControlledModel.objects.create(name="x", rbac_context="A")
    ExampleAccessControlledModel.objects.create(name="y", rbac_context="A")
    many = [UserString(c) for c in "ABCDEFGH"]
    hook(lambda body: many)
    objects_hook(lambda o: many)
    status = {"detail": 404, "write": 403, "list": 200}[request_kind]

    def request(front_end):
        for _ in range(3):
            response = {
                "detail": lambda: send(
                    user, "GET", f"{OBJECTS_URL[front_end]}{obj.pk}/"
                ),
                "write": lambda: send(
                    user,
                    "POST",
                    HOOKED[front_end],
                    {"rbac_context": "A", "name": "x"},
                ),
                "list": lambda: send(user, "GET", OBJECTS_URL[front_end]),
            }[request_kind]()
            assert response.status_code == status, response.content

    assert _logged_on_both(caplog, request) == _alike([("collections", "UserString")])


@pytest.mark.parametrize("everywhere", [False, True], ids=["in-names", "everywhere"])
def test_a_mixed_json_rbac_context_logs_each_type_once(user, everywhere, caplog):
    granted(user, {"http.POST": [EXAMPLE]}, everywhere)
    context = [0, 1.5, True, {}, None, [0], "A", 2, 2.5, False, {"a": 1}]

    def request(front_end):
        response = send(
            user, "POST", HOOKED[front_end], {"rbac_context": context, "name": "x"}
        )
        # 400: an object or array in the list names no context.
        assert response.status_code == 400, response.content

    logged = _logged_on_both(caplog, request)
    for front_end in FRONT_ENDS:
        assert len(logged[front_end]) == 4
        assert set(logged[front_end]) == {INT, FLOAT, BOOL, DICT}


# A SimpleLazyObject is one context, never evaluated (not even to tell whether
# it is an array), that names no context.


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.parametrize("everywhere", [False, True], ids=["in-names", "everywhere"])
@pytest.mark.parametrize("value", ["A", ["A"]], ids=["wrapping-A", "wrapping-list-A"])
@pytest.mark.parametrize("given", ["bare", "listed"])
def test_a_simple_lazy_object_returned_is_never_evaluated(
    user, hook, front_end, everywhere, value, given
):
    granted(user, {"http.POST": [EXAMPLE]}, everywhere)
    calls = []

    def read():
        calls.append(value)
        return value

    def contexts_from(body):
        context = SimpleLazyObject(read)
        return context if given == "bare" else [context]

    hook(contexts_from)

    response = send(user, "POST", HOOKED[front_end], {"rbac_context": "A", "name": "x"})

    assert response.status_code == (201 if everywhere else 403), response.content
    assert calls == []


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.parametrize("everywhere", [False, True], ids=["in-names", "everywhere"])
@pytest.mark.parametrize("value", ["A", ["A"]], ids=["wrapping-A", "wrapping-list-A"])
def test_an_objects_simple_lazy_object_is_never_evaluated(
    user, objects_hook, front_end, everywhere, value
):
    granted(user, {"http.GET": [EXAMPLE, f"{EXAMPLE}/list"]}, everywhere)
    obj = ExampleAccessControlledModel.objects.create(name="x", rbac_context="A")
    calls = []

    def read():
        calls.append(value)
        return value

    objects_hook(lambda o: [SimpleLazyObject(read)])

    detail = send(user, "GET", f"{OBJECTS_URL[front_end]}{obj.pk}/")
    listed = send(user, "GET", OBJECTS_URL[front_end])

    assert detail.status_code == (200 if everywhere else 404), detail.content
    names = [item["content"]["name"] for item in listed.json()["content"]]
    assert names == (["x"] if everywhere else [])
    assert calls == []


# A JSON body's number or bool rbac_context names no context either, alike on
# both front ends: a number is then written by a "*" grantee as its str; a bool,
# an array of numbers, an object or null is then refused by validation (400).


@pytest.mark.parametrize("everywhere", [False, True], ids=["in-names", "everywhere"])
@pytest.mark.parametrize(
    "context, stored, logged",
    [
        pytest.param(5, "5", [INT], id="int-5"),
        pytest.param(1.5, "1.5", [FLOAT], id="float-1.5"),
        pytest.param(True, None, [BOOL], id="bool-true"),
        pytest.param([5], None, [INT], id="array-of-int-5"),
        pytest.param([1.5], None, [FLOAT], id="array-of-float-1.5"),
        pytest.param({}, None, [DICT], id="object"),
        pytest.param(None, None, [], id="null"),
    ],
)
def test_a_json_rbac_context_that_is_not_a_string_names_no_context(
    user, everywhere, context, stored, logged, caplog
):
    granted(user, {"http.POST": [EXAMPLE]}, everywhere)
    if not everywhere:
        status = 403
    else:
        status = 400 if stored is None else 201

    def request(front_end):
        response = send(
            user, "POST", HOOKED[front_end], {"rbac_context": context, "name": "x"}
        )
        assert response.status_code == status, response.content

    assert _logged_on_both(caplog, request) == _alike(logged)
    assert stored_examples() == ([(stored, "x")] * 2 if status == 201 else [])


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.parametrize(
    "equal",
    [
        pytest.param(lambda: UserString("__x"), id="UserString-__x"),
        pytest.param(lambda: Text("__x"), id="sequence-hashing-and-comparing-as-__x"),
    ],
)
def test_a_reserved_context_beside_a_value_equal_to_it_is_refused(
    user, hook, front_end, equal
):
    # contexts_of_each keeps both: the reserved str is refused (400), even for
    # a user granted in every context.
    granted(user, {"http.POST": [EXAMPLE]}, everywhere=True)
    hook(access.contexts_of_each(lambda item: [equal(), "__x"]))

    response = send(user, "POST", HOOKED[front_end], {"rbac_context": "A", "name": "x"})

    assert response.status_code == 400, response.content
    assert response.json()["code"] == "reserved_rbac_context"
    assert stored_examples() == []


# The check after a write reads an object's contexts (contexts_for) by the
# same names, on both front ends: POST (201) and PUT (200) to the objects.

WRITE = {"http.POST": [EXAMPLE], "http.PUT": [EXAMPLE], "http.GET": [EXAMPLE]}


def _write(user, front_end, method, obj, name="x"):
    url = OBJECTS_URL[front_end] + ("" if method == "POST" else f"{obj.pk}/")
    return send(
        user, method, url, {"rbac_context": "A", "name": name}, **{"If-Match": "*"}
    )


WRITTEN = {"POST": (201, [("A", "x"), ("A", "y")]), "PUT": (200, [("A", "x")])}


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.parametrize("method", ["POST", "PUT"])
def test_a_reserved_name_that_is_not_a_str_beside_the_column_is_written(
    user, objects_hook, front_end, method
):
    # Not reserved (it names no context): the column "A" suffices.
    granted(user, WRITE, everywhere=False)
    obj = ExampleAccessControlledModel.objects.create(name="y", rbac_context="A")
    objects_hook(lambda o: [o.rbac_context, lazystr("__x")])

    response = _write(user, front_end, method, obj)

    status, stored = WRITTEN[method]
    assert response.status_code == status, response.content
    assert stored_examples() == stored


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.parametrize("method", ["POST", "PUT"])
@pytest.mark.parametrize("everywhere", [False, True], ids=["in-names", "everywhere"])
def test_an_object_written_into_a_context_that_is_not_a_str_needs_any_context(
    user, objects_hook, front_end, method, everywhere
):
    # The object named "x" is in UserString("A") only, once written.
    granted(user, WRITE, everywhere)
    obj = ExampleAccessControlledModel.objects.create(name="y", rbac_context="A")
    objects_hook(
        lambda o: [UserString(o.rbac_context)] if o.name == "x" else [o.rbac_context]
    )

    response = _write(user, front_end, method, obj)

    status, stored = WRITTEN[method] if everywhere else (403, [("A", "y")])
    assert response.status_code == status, response.content
    assert stored_examples() == stored


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.parametrize("method", ["POST", "PUT"])
@pytest.mark.parametrize("everywhere", [False, True], ids=["in-names", "everywhere"])
def test_an_objects_simple_lazy_object_is_never_evaluated_by_a_write(
    user, objects_hook, front_end, method, everywhere
):
    granted(user, WRITE, everywhere)
    obj = ExampleAccessControlledModel.objects.create(name="y", rbac_context="A")
    calls = []

    def read():
        calls.append("A")
        return "A"

    objects_hook(
        lambda o: [SimpleLazyObject(read)] if o.name == "x" else [o.rbac_context]
    )

    response = _write(user, front_end, method, obj)

    status, stored = WRITTEN[method] if everywhere else (403, [("A", "y")])
    assert response.status_code == status, response.content
    assert stored_examples() == stored
    assert calls == []


# A PUT is checked in the contexts its contexts_from names, as a POST is; a
# PATCH is not (it names no context it is checked in): its object is.


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.parametrize("method", ["PUT", "PATCH"])
@pytest.mark.parametrize("everywhere", [False, True], ids=["in-names", "everywhere"])
@pytest.mark.parametrize(
    "make",
    [
        pytest.param(
            lambda: lazystr("__SOME_CONTEXT__"), id="lazystr-__SOME_CONTEXT__"
        ),
        pytest.param(lambda: [UserString("A")], id="UserString-A-listed"),
        pytest.param(lambda: 5, id="int-5"),
    ],
)
def test_a_context_returned_that_is_not_a_str_on_put_and_patch(
    user, hook, front_end, method, everywhere, make
):
    granted(
        user,
        {"http.PUT": [EXAMPLE], "http.PATCH": [EXAMPLE], "http.GET": [EXAMPLE]},
        everywhere,
    )
    obj = ExampleAccessControlledModel.objects.create(name="y", rbac_context="A")
    hook(lambda body: make())

    response = send(
        user,
        method,
        f"{HOOKED[front_end]}{obj.pk}/",
        {"rbac_context": "A", "name": "x"},
        **{"If-Match": "*"},
    )

    allowed = everywhere or method == "PATCH"
    assert response.status_code == (200 if allowed else 403), response.content
    assert stored_examples() == [("A", "x" if allowed else "y")]


# A list rbac_context in a JSON body: each value is checked as the object
# written there (#56), alike on both front ends, before the field refuses a
# list (400).


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.parametrize(
    "context, status",
    [
        pytest.param(["secret"], 403, id="list-of-secret"),
        pytest.param(["public", "secret"], 403, id="public-and-secret"),
        pytest.param(["public"], 400, id="list-of-public"),
        pytest.param("secret", 403, id="secret"),
        # Allowed before the save, but the check after it reads the saved
        # object, whose condition fields (to_cel) have no rbac_context.
        pytest.param("public", 403, id="public"),
    ],
)
def test_a_negated_condition_reads_each_value_of_a_list_rbac_context(
    user, front_end, context, status
):
    grant(
        user, {"http.POST": {EXAMPLE: {"condition": "rbac_context != 'secret'"}}}, "*"
    )

    response = send(
        user, "POST", HOOKED[front_end], {"rbac_context": context, "name": "x"}
    )

    assert response.status_code == status, response.content
    assert stored_examples() == []


# An array or object in a list rbac_context names no context: refused (400,
# naming the field) before any grant, alike on both front ends.

NOT_A_CONTEXT_ERRORS = {
    "rbac_context": [
        {
            "code": "invalid",
            "message": "A context is a string, not an array or object.",
        }
    ]
}


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.parametrize(
    "context",
    [
        pytest.param([["A"]], id="array-of-A"),
        pytest.param([{"a": 1}], id="object"),
        pytest.param(["A", ["B"]], id="A-and-array-of-B"),
    ],
)
def test_an_array_or_object_in_a_list_rbac_context_is_refused(user, front_end, context):
    grant(user, {"http.POST": [EXAMPLE]}, "*")

    response = send(
        user, "POST", HOOKED[front_end], {"rbac_context": context, "name": "x"}
    )

    assert response.status_code == 400, response.content
    assert response.json()["errors"] == NOT_A_CONTEXT_ERRORS
    assert stored_examples() == []


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.parametrize(
    "context",
    [
        pytest.param(["__SOME_CONTEXT__"], id="list-of-some-context"),
        pytest.param("__SOME_CONTEXT__", id="some-context"),
    ],
)
def test_a_reserved_rbac_context_left_out_by_contexts_from_is_refused(
    user, hook, front_end, context
):
    grant(user, {"http.POST": [EXAMPLE]}, "Z")
    hook(lambda body: ["Z"])

    response = send(
        user, "POST", HOOKED[front_end], {"rbac_context": context, "name": "x"}
    )

    assert response.status_code == 400, response.content
    assert response.json()["code"] == "reserved_rbac_context"
    assert stored_examples() == []


# An AccessError subclass of your own with a field attribute answers as its
# class does: only InvalidContext is a validation problem.


class FieldDenied(access.AccessDenied):
    field = "owner"


class FieldNotFound(access.ObjectNotFound):
    field = "owner"


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.parametrize(
    "error, status, code",
    [
        pytest.param(FieldDenied, 403, "permission_denied", id="denied"),
        pytest.param(FieldNotFound, 404, "not_found", id="not-found"),
    ],
)
def test_an_access_error_with_a_field_answers_as_its_class(
    user, hook, front_end, error, status, code
):
    grant(user, {"http.POST": [EXAMPLE]}, "A")

    def contexts_from(body):
        raise error()

    hook(contexts_from)

    response = send(user, "POST", HOOKED[front_end], {"rbac_context": "A", "name": "x"})

    assert response.status_code == status, response.content
    assert response.json()["code"] == code
    assert "errors" not in response.json()


class NoSuperDenied(access.AccessDenied):
    def __init__(self):  # Does not call super().__init__.
        self.message = "Not yours."


class NoSuperNoMessageDenied(access.AccessDenied):
    def __init__(self):  # Neither calls super().__init__ nor sets a message.
        pass


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.parametrize(
    "error, detail",
    [
        (NoSuperDenied, "Not yours."),
        (NoSuperNoMessageDenied, access.AccessDenied.default_message),
    ],
)
def test_an_access_error_that_skips_init_answers_without_reasons(
    user, hook, front_end, error, detail
):
    grant(user, {"http.POST": [EXAMPLE]}, "A")

    def contexts_from(body):
        raise error()

    hook(contexts_from)

    response = send(user, "POST", HOOKED[front_end], {"rbac_context": "A", "name": "x"})

    assert response.status_code == 403, response.content
    assert response.json()["code"] == "permission_denied"
    assert response.json()["detail"] == detail
    assert "reasons" not in response.json()


# A PATCH into a reserved context is refused (400) alike on both front ends:
# after the save on DRF and crud_router (rolled back), before it with
# rbac_load alone.


@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_a_patch_into_a_reserved_context_is_refused(user, front_end):
    grant(user, {"http.PATCH": [EXAMPLE], "http.GET": [EXAMPLE]}, "A")
    item = ExampleAccessControlledModel.objects.create(name="a", rbac_context="A")

    response = send(
        user,
        "PATCH",
        f"{HOOKED[front_end]}{item.pk}/",
        {"rbac_context": "__SOME_CONTEXT__"},
        **{"If-Match": "*"},
    )

    assert response.status_code == 400, response.content
    assert response.json()["code"] == "reserved_rbac_context"
    item.refresh_from_db()
    assert item.rbac_context == "A"


# An AccessError subclass of your own with a code of its own answers alike on
# both front ends (problem details).


class MyReserved(access.ReservedContext):
    code = "my_reserved"


class MyInvalidCode(access.InvalidContext):
    code = "bad_owner"


class MyInvalidField(access.InvalidContext):
    field = "owner"
    default_message = "Not an owner of ours."


@pytest.mark.parametrize(
    "error",
    [
        pytest.param(MyReserved, id="reserved-with-a-code"),
        pytest.param(MyInvalidCode, id="invalid-with-a-code"),
        pytest.param(MyInvalidField, id="invalid-with-a-field"),
    ],
)
def test_an_access_error_of_your_own_answers_alike(user, hook, error):
    grant(user, {"http.POST": [EXAMPLE]}, "A")

    def contexts_from(body):
        raise error()

    hook(contexts_from)

    answers = {
        front_end: send(
            user, "POST", HOOKED[front_end], {"rbac_context": "A", "name": "x"}
        )
        for front_end in FRONT_ENDS
    }

    assert {f: r.status_code for f, r in answers.items()} == {"drf": 400, "ninja": 400}
    assert answers["drf"].json() == answers["ninja"].json()
    body = answers["ninja"].json()
    if issubclass(error, access.InvalidContext):
        assert body["errors"] == {
            error.field: [{"code": error.code, "message": error.default_message}]
        }
    else:
        assert (body["code"], body["detail"]) == (error.code, error.default_message)
