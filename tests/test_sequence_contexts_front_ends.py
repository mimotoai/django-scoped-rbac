"""
#55 on both front ends: a ``contexts_from`` may name contexts in any sequence
(a string-like value being one context); a body whose contexts are nested
deeply is answered as any other (401, or 400 for a reserved context), not a
500; contexts in a cycle are refused; DRF and ninja answer alike.
"""

import json
from collections import UserString

import pytest
from django.test import Client
from django.urls import include, path
from django.utils.functional import lazystr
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
from .helpers import EXAMPLE, grant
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
    "named, status",
    [
        pytest.param(UserString("A"), 201, id="UserString-A"),
        pytest.param(UserString("AB"), 403, id="UserString-AB"),
    ],
)
def test_a_string_like_context_returned_is_one_context(
    user, hook, front_end, named, status
):
    # "AB" is one context (not "A" and "B"): not granted.
    grant(user, {"http.POST": [EXAMPLE]}, "A")
    hook(lambda body: named)

    response = send(user, "POST", HOOKED[front_end], {"rbac_context": "A", "name": "x"})

    assert response.status_code == status, response.content


@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_a_nested_value_of_a_repeated_rbac_context_needs_its_grant(user, front_end):
    grant(user, {"http.POST": [EXAMPLE]}, "A")

    response = send(
        user, "POST", HOOKED[front_end], {"rbac_context": ["A", ["B"]], "name": "x"}
    )

    assert response.status_code == 403, response.content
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
    [("A", 401, "not_authenticated"), ("__x", 400, "reserved_rbac_context")],
)
def test_a_deeply_nested_rbac_context_is_answered(front_end, context, status, code):
    # "A" shows only that nothing crashes: the anonymous user gets a 401
    # whatever contexts are read. "__x" (400) shows they are read at depth.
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


# A reserved context named by a string-like value is refused (400).

RESERVED_FORMS = [
    pytest.param(lambda name: UserString(name), id="bare"),
    pytest.param(lambda name: [UserString(name)], id="in-a-list"),
    pytest.param(lambda name: Contexts([Contexts([UserString(name)])]), id="nested"),
    pytest.param(lambda name: lazystr(name), id="lazy-bare"),
    pytest.param(lambda name: [lazystr(name)], id="lazy-in-a-list"),
    pytest.param(lambda name: Contexts([[lazystr(name)]]), id="lazy-nested"),
]


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.parametrize("form", RESERVED_FORMS)
@pytest.mark.parametrize("name", ["__SOME_CONTEXT__", "*"])
def test_a_string_like_reserved_context_is_refused(user, hook, front_end, form, name):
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


# A string-like value of your own names no context (not a str): it is not
# reserved (400), but it finds no grant of a named context (403).


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.parametrize(
    "form",
    [
        pytest.param(lambda name: Text(name), id="bare"),
        pytest.param(lambda name: [Text(name)], id="in-a-list"),
        pytest.param(lambda name: Contexts([[Text(name)]]), id="nested"),
    ],
)
@pytest.mark.parametrize("name", ["__SOME_CONTEXT__", "*", "A"])
def test_a_string_like_value_of_your_own_names_no_context(
    user, hook, front_end, form, name
):
    grant(user, {"http.POST": [EXAMPLE]}, "A")
    hook(lambda body: form(body["project"]))

    response = send(
        user,
        "POST",
        HOOKED[front_end],
        {"rbac_context": "A", "name": "x", "project": name},
    )

    assert response.status_code == 403, response.content
    assert stored_examples() == []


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
        pytest.param(lambda: [[UserString("__x")]], id="nested-UserString"),
        pytest.param(lambda: [lazystr("__SOME_CONTEXT__")], id="lazystr"),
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
