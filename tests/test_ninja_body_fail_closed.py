"""
The body a ninja operation authorizes is the body it validates: an adopter's
item operations that take a typed payload (which ninja's parser reads with
``json.loads(request.body)``) and rely on ``rbac_load`` alone, without
``item_check`` or ``save_checked``. A body DRF cannot read is refused with
DRF's answer (400 ``parse_error``, 415), never authorized as ``{}``; a body
whose declared charset reads it otherwise than ninja's parser is refused too.
"""

import functools
import io
import json

import pytest
from django.http import HttpResponse
from django.test import Client
from django.test.client import BOUNDARY, encode_multipart
from django.urls import path
from ninja import File, Form, NinjaAPI, Query, Schema, Status, UploadedFile
from rest_framework.response import Response
from rest_framework.views import APIView
from scrudful.entity import Entity
from scrudful.ninja import ScrudfulRouter, described, scrudful

from scoped_rbac import access, bodies
from scoped_rbac.ninja import (
    authorize_write,
    default_contexts_from,
    install_error_handlers,
    rbac_load,
    request_content,
    save_checked,
)

from .helpers import EXAMPLE, MULTI, grant
from .models import ExampleAccessControlledModel, ExampleWithMultipleContexts
from .test_ninja_blocks import ExampleIn, ExampleOut, ExamplePatch, _updater

pytestmark = [pytest.mark.urls(__name__), pytest.mark.django_db]

load = rbac_load(ExampleAccessControlledModel, EXAMPLE)
router = ScrudfulRouter()


def _write(obj, payload):
    obj.rbac_context = payload.rbac_context
    obj.name = payload.name
    obj.save()
    return obj


@router.put("/plain/{pk}/", response=ExampleOut)
@scrudful(load=load)
def put_plain(request, pk: str, payload: ExampleIn, obj):
    return _write(obj, payload)


@router.patch("/plain/{pk}/", response=ExampleOut)
@scrudful(load=load)
def patch_plain(request, pk: str, payload: ExamplePatch, obj):
    for name, value in payload.model_dump(exclude_unset=True).items():
        setattr(obj, name, value)
    obj.save()
    return obj


@access.contexts_of_each
def defaulting_contexts(body):
    """A contexts_from that names "" for a body without context fields."""
    return [body.get("rbac_context", ""), *body.get("rbac_contexts", [])]


load_defaulting = rbac_load(
    ExampleAccessControlledModel, EXAMPLE, contexts_from=defaulting_contexts
)


@router.patch("/defaulting/{pk}/", response=ExampleOut)
@scrudful(load=load_defaulting)
def patch_defaulting(request, pk: str, payload: ExamplePatch, obj):
    for name, value in payload.model_dump(exclude_unset=True).items():
        setattr(obj, name, value)
    obj.save()
    return obj


@access.contexts_of_each
def contract_contexts(body):
    """A contexts_from following the contract: the contexts the body writes,
    or None when it writes none."""
    if "rbac_context" not in body:
        return None
    return [body["rbac_context"]]


load_contract = rbac_load(
    ExampleAccessControlledModel, EXAMPLE, contexts_from=contract_contexts
)
load_wrapped_default = rbac_load(
    ExampleAccessControlledModel,
    EXAMPLE,
    contexts_from=functools.partial(default_contexts_from),
)


@router.patch("/contract/{pk}/", response=ExampleOut)
@scrudful(load=load_contract)
def patch_contract(request, pk: str, payload: ExamplePatch, obj):
    for name, value in payload.model_dump(exclude_unset=True).items():
        setattr(obj, name, value)
    obj.save()
    return obj


@router.put("/wrapped/{pk}/", response=ExampleOut)
@scrudful(load=load_wrapped_default)
def put_wrapped(request, pk: str, payload: ExampleIn, obj):
    return _write(obj, payload)


@router.put("/async/{pk}/", response=ExampleOut)
@scrudful(load=load)
async def put_async(request, pk: str, payload: ExampleIn, obj):
    from asgiref.sync import sync_to_async

    return await sync_to_async(_write)(obj, payload)


@router.put("/saved/{pk}/", response=ExampleOut)
@scrudful(load=load)
def put_saved(request, pk: str, payload: ExampleIn, obj):
    return save_checked(
        request, EXAMPLE, instance=obj, save=_updater(obj, payload.model_dump())
    )


@router.put("/form/{pk}/", response=ExampleOut)
@scrudful(load=load)
def put_form(request, pk: str, payload: Form[ExampleIn], obj):
    return _write(obj, payload)


@router.patch("/form/{pk}/", response=ExampleOut)
@scrudful(load=load)
def patch_form(request, pk: str, payload: Form[ExamplePatch], obj):
    for name, value in payload.model_dump(exclude_unset=True).items():
        setattr(obj, name, value)
    obj.save()
    return obj


@router.put("/form-async/{pk}/", response=ExampleOut)
@scrudful(load=load)
async def put_form_async(request, pk: str, payload: Form[ExampleIn], obj):
    from asgiref.sync import sync_to_async

    return await sync_to_async(_write)(obj, payload)


def _create_from_form(request, payload):
    body = request_content(request)
    authorize_write(request, EXAMPLE, default_contexts_from(body), body)
    return ExampleAccessControlledModel.objects.create(**payload.model_dump())


@router.post("/form/", response={201: ExampleOut})
@described(Entity())
def post_form(request, payload: Form[ExampleIn]):
    return Status(201, _create_from_form(request, payload))


@router.post("/form-async/", response={201: ExampleOut})
@described(Entity())
async def post_form_async(request, payload: Form[ExampleIn]):
    from asgiref.sync import sync_to_async

    return Status(201, await sync_to_async(_create_from_form)(request, payload))


class ContextsIn(Schema):
    name: str
    rbac_contexts: list[str] = []


def _create_in_contexts(request, payload):
    # rbac_contexts names contexts (any one passes the request-level check),
    # but the model has no such field: the object lands in its default
    # rbac_context "", which save_checked checks after the save.
    body = request_content(request)
    authorize_write(request, EXAMPLE, default_contexts_from(body), body)
    return save_checked(
        request,
        EXAMPLE,
        instance=None,
        model=ExampleAccessControlledModel,
        save=lambda: ExampleAccessControlledModel.objects.create(name=payload.name),
    )


@router.post("/contexts-form/", response={201: ExampleOut})
@described(Entity())
def post_contexts_form(request, payload: Form[ContextsIn]):
    return Status(201, _create_in_contexts(request, payload))


@router.post("/contexts-form-async/", response={201: ExampleOut})
@described(Entity())
async def post_contexts_form_async(request, payload: Form[ContextsIn]):
    from asgiref.sync import sync_to_async

    return Status(201, await sync_to_async(_create_in_contexts)(request, payload))


class NameIn(Schema):
    name: str
    rbac_contexts: list[str] = []


@access.contexts_of_each
def multi_contexts(body):
    """An adopter's contexts_from for a writable multi-context field: the
    contexts the body writes (its rbac_context only if it has one), any one of
    which suffices (as docs/policies.rst shows it)."""
    if "rbac_context" not in body and "rbac_contexts" not in body:
        return None  # writes no context
    contexts = body.get("rbac_contexts", [])
    contexts = list(contexts) if bodies.is_array(contexts) else [contexts]
    if "rbac_context" in body:
        contexts.insert(0, body["rbac_context"])
    return contexts


load_multi = rbac_load(
    ExampleAccessControlledModel, EXAMPLE, contexts_from=multi_contexts
)


@router.put("/multi/{pk}/", response=ExampleOut)
@scrudful(load=load_multi)
def put_multi(request, pk: str, payload: NameIn, obj):
    return save_checked(
        request, EXAMPLE, instance=obj, save=_updater(obj, {"name": payload.name})
    )


# A model with several contexts (ExampleWithMultipleContexts: context_1 and
# context_2), written as an rbac_contexts list, with the contexts_from of
# docs/policies.rst.


@access.contexts_of_each
def documented_contexts_from(body):
    if "rbac_context" not in body and "rbac_contexts" not in body:
        return None  # writes no context
    contexts = body.get("rbac_contexts", [])
    contexts = list(contexts) if bodies.is_array(contexts) else [contexts]
    if "rbac_context" in body:
        contexts.insert(0, body["rbac_context"])
    return contexts


class ContextsListIn(Schema):
    rbac_contexts: list[str]


class MultiOut(Schema):
    id: int
    context_1: str
    context_2: str


load_contexts = rbac_load(
    ExampleWithMultipleContexts, MULTI, contexts_from=documented_contexts_from
)


def _write_contexts(obj, payload):
    def save():
        obj.context_1, obj.context_2 = payload.rbac_contexts
        obj.save()
        return obj

    return save


@router.put("/contexts/plain/{pk}/", response=MultiOut)
@scrudful(load=load_contexts)
def put_contexts_plain(request, pk: str, payload: ContextsListIn, obj):
    return _write_contexts(obj, payload)()


@router.put("/contexts/saved/{pk}/", response=MultiOut)
@scrudful(load=load_contexts)
def put_contexts_saved(request, pk: str, payload: ContextsListIn, obj):
    return save_checked(
        request, MULTI, instance=obj, save=_write_contexts(obj, payload)
    )


@router.post("/upload/")
@described(Entity())
def upload(request, file: File[UploadedFile], payload: ExampleIn):
    return {"name": payload.name}


@router.post("/upload-form/")
@described(Entity())
def upload_form(request, file: File[UploadedFile], payload: Form[ExampleIn]):
    return {"name": payload.name, "size": file.size}


class TaggedIn(Schema):
    name: str
    rbac_context: str
    tags: list[str] = []


@router.post("/tags-form/", response={201: ExampleOut})
@described(Entity())
def post_tags_form(request, payload: Form[TaggedIn]):
    """A Form with a list field (tags), checked before the save only."""
    body = request_content(request)
    authorize_write(request, EXAMPLE, default_contexts_from(body), body)
    return Status(
        201,
        ExampleAccessControlledModel.objects.create(
            name=payload.name, rbac_context=payload.rbac_context
        ),
    )


@router.put("/tags-form/{pk}/", response=ExampleOut)
@scrudful(load=load)
def put_tags_form(request, pk: str, payload: Form[TaggedIn], obj):
    """A Form with a list field (tags), checked by rbac_load alone."""
    obj.name = payload.name
    obj.save()
    return obj


@router.post("/each-context/", response={201: list[ExampleOut]})
@described(Entity())
def post_each_context(request, name: Form[str], rbac_context: Form[list[str]]):
    """One object per context given (a bulk create), checked before the save
    only."""
    body = request_content(request)
    authorize_write(request, EXAMPLE, default_contexts_from(body), body)
    return Status(
        201,
        [
            ExampleAccessControlledModel.objects.create(name=name, rbac_context=c)
            for c in rbac_context
        ],
    )


class EachContextIn(Schema):
    name: str
    rbac_context: list[str]


@router.post("/each-context-json/", response={201: list[ExampleOut]})
@described(Entity())
def post_each_context_json(request, payload: EachContextIn):
    body = request_content(request)
    authorize_write(request, EXAMPLE, default_contexts_from(body), body)
    return Status(
        201,
        [
            ExampleAccessControlledModel.objects.create(
                name=payload.name, rbac_context=c
            )
            for c in payload.rbac_context
        ],
    )


@router.post("/query-body/")
@described(Entity())
def query_and_body(request, q: Query[str], payload: ExampleIn):
    """A query parameter, read before a JSON body parameter."""
    return {"q": q, "name": payload.name}


@router.post("/query-only/")
@described(Entity())
def query_only(request, q: Query[str]):
    """A write reading a query parameter only (and no body)."""
    return {"q": q}


@router.post("/writes-no-context/", response={201: ExampleOut})
@described(Entity())
def post_writing_no_context(request, payload: ExampleIn):
    """A write whose contexts_from says it writes no context, checked by
    authorize_write alone (in "", with the body)."""
    authorize_write(request, EXAMPLE, None, request_content(request))
    return Status(201, ExampleAccessControlledModel.objects.create(**payload.dict()))


load_writing_no_context = rbac_load(
    ExampleAccessControlledModel, EXAMPLE, contexts_from=lambda body: None
)


@router.patch("/patch-writes-no-context/{pk}/", response=ExampleOut)
@scrudful(load=load_writing_no_context)
def patch_writing_no_context(request, pk: str, payload: ExamplePatch, obj):
    """A PATCH whose contexts_from says it writes no context, checked by
    rbac_load alone (no save_checked)."""
    for name, value in payload.model_dump(exclude_unset=True).items():
        setattr(obj, name, value)
    obj.save()
    return obj


@router.get("/query/")
@described(Entity())
def read_query(request, tag: str, tags: Query[list[str]] = None):
    """A query parameter (single-valued) and a list one."""
    return {"tag": tag, "tags": tags}


@router.get("/retry-after/")
@described(Entity())
def retry_after(request):
    response = HttpResponse(status=429)
    response["Retry-After"] = "0"
    return response


class RetryAfterView(APIView):
    permission_classes = []

    def get(self, request):
        return Response(status=429, headers={"Retry-After": "0"})


api = NinjaAPI(urls_namespace="test-ninja-body-fail-closed", docs_url=None)
api.add_router("/", router)
install_error_handlers(api)

urlpatterns = [
    path("ninja/", api.urls),
    path("drf/retry-after/", RetryAfterView.as_view()),
]

ROUTES = ("plain", "async", "saved")
INTO_B = {"rbac_context": "B", "name": "x"}


@pytest.fixture
def item(user):
    # May PUT only in "": a body moving the object to "B" must be refused.
    grant(user, {"http.PUT": [EXAMPLE], "http.GET": [EXAMPLE]}, "")
    return ExampleAccessControlledModel.objects.create(name="a", rbac_context="")


def put(user, route, item, body, content_type="application/json"):
    client = Client()
    client.force_login(user)
    return client.generic(
        "PUT", f"/ninja/{route}/{item.pk}/", body, content_type=content_type
    )


def assert_refused(response, item, status, code):
    assert response.status_code == status, response.content
    assert json.loads(response.content)["code"] == code
    item.refresh_from_db()
    assert (item.rbac_context, item.name) == ("", "a")


@pytest.mark.parametrize("route", ROUTES)
def test_a_readable_body_is_checked_in_its_contexts(user, item, route):
    response = put(user, route, item, json.dumps(INTO_B))

    assert_refused(response, item, 403, "permission_denied")


@pytest.mark.parametrize("route", ROUTES)
def test_a_body_in_its_context_is_written(user, item, route):
    response = put(user, route, item, json.dumps({"rbac_context": "", "name": "x"}))

    assert response.status_code == 200, response.content
    item.refresh_from_db()
    assert item.name == "x"


@pytest.mark.parametrize("route", ROUTES)
@pytest.mark.parametrize(
    "body",
    [
        json.dumps(INTO_B).encode("utf-16"),
        json.dumps(INTO_B).encode("utf-32"),
        b"\xef\xbb\xbf" + json.dumps(INTO_B).encode(),
        b'{"rbac_context": "B", "name": "x", "n": NaN}',
        b'{"rbac_context": "B", "name": "x", "n": Infinity}',
    ],
    ids=["utf-16", "utf-32", "bom", "nan", "infinity"],
)
def test_a_body_drf_cannot_read_is_a_400(user, item, route, body):
    # DRF's JSONParser refuses it (400 parse_error); ninja's parser reads it.
    response = put(user, route, item, body)

    assert_refused(response, item, 400, "parse_error")


@pytest.mark.parametrize("route", ROUTES)
def test_a_json_body_of_another_media_type_is_a_415(user, item, route):
    response = put(user, route, item, json.dumps(INTO_B), "text/plain")

    assert_refused(response, item, 415, "unsupported_media_type")


@pytest.mark.parametrize("route", ROUTES)
def test_a_body_its_charset_reads_otherwise_is_a_400(user, item, route):
    # UTF-8 bytes declared as latin-1: DRF reads "BÃ©", ninja's parser "Bé".
    body = json.dumps({"rbac_context": "Bé", "name": "x"}, ensure_ascii=False)
    grant(user, {"http.PUT": [EXAMPLE]}, "BÃ©")

    response = put(
        user, route, item, body.encode(), "application/json; charset=latin-1"
    )

    assert_refused(response, item, 400, "parse_error")


def test_a_form_body_is_checked_in_its_fields(user, item, settings):
    # With ninja's middleware giving a PUT its form fields (request.POST),
    # they are what is authorized; without it, the PUT has none (400).
    settings.MIDDLEWARE = [
        *settings.MIDDLEWARE,
        "ninja.compatibility.files.fix_request_files_middleware",
    ]
    response = put(
        user,
        "form",
        item,
        "rbac_context=B&name=x",
        "application/x-www-form-urlencoded",
    )

    assert_refused(response, item, 403, "permission_denied")


@pytest.mark.parametrize("url", ["/ninja/retry-after/", "/drf/retry-after/"])
def test_an_explicit_retry_after_0_is_kept(url):
    # Only the Retry-After: 0 of ninja's own throttles is dropped (as DRF
    # sends none); a handler's own header is the handler's.
    response = Client().get(url)

    assert response.status_code == 429
    assert response["Retry-After"] == "0"


def test_a_json_part_of_a_multipart_body_is_a_415(user):
    # ninja parses a body parameter of a multipart form as JSON; DRF's front
    # end reads only JSON bodies (415), and so does the parser scoped-rbac sets.
    client = Client()
    client.force_login(user)
    response = client.post(
        "/ninja/upload/",
        {"file": io.BytesIO(b"x"), "payload": json.dumps(INTO_B)},
    )

    assert response.status_code == 415, response.content
    assert json.loads(response.content)["code"] == "unsupported_media_type"


def test_form_and_file_parameters_are_read_as_by_ninja(user):
    client = Client()
    client.force_login(user)
    response = client.post(
        "/ninja/upload-form/",
        {"file": io.BytesIO(b"xyz"), "name": "n", "rbac_context": "B"},
    )

    assert response.status_code == 200, response.content
    assert response.json() == {"name": "n", "size": 3}


@pytest.mark.parametrize("route", ["form", "form-async"])
@pytest.mark.parametrize("context, status", [("B", 403), ("", 201)])
def test_a_created_form_is_checked_in_its_fields(user, route, context, status):
    grant(user, {"http.POST": [EXAMPLE]}, "")
    client = Client()
    client.force_login(user)

    response = client.post(
        f"/ninja/{route}/",
        f"rbac_context={context}&name=x",
        content_type="application/x-www-form-urlencoded",
    )

    assert response.status_code == status, response.content
    created = ExampleAccessControlledModel.objects.filter(name="x")
    assert [row.rbac_context for row in created] == ([""] if status == 201 else [])


def form_client(user, settings):
    settings.MIDDLEWARE = [
        *settings.MIDDLEWARE,
        "ninja.compatibility.files.fix_request_files_middleware",
    ]
    client = Client()
    client.force_login(user)
    return client


URLENCODED = "application/x-www-form-urlencoded"


@pytest.mark.parametrize("route", ["form", "form-async"])
@pytest.mark.parametrize(
    "body",
    ["rbac_context=&rbac_context=B&name=x", "rbac_context=B&rbac_context=&name=x"],
)
def test_a_repeated_single_valued_form_field_is_refused(
    user, item, route, body, settings
):
    # A single-valued Form field would read one of the values (the last):
    # the field is refused (400) before anything is checked or written (#56).
    client = form_client(user, settings)
    response = client.generic(
        "PUT", f"/ninja/{route}/{item.pk}/", body, content_type=URLENCODED
    )
    assert_refused(response, item, 400, "invalid")

    grant(user, {"http.POST": [EXAMPLE]}, "")
    created = client.post(f"/ninja/{route}/", body, content_type=URLENCODED)
    assert created.status_code == 400, created.content
    assert not ExampleAccessControlledModel.objects.filter(name="x").exists()


@pytest.mark.parametrize("route", ["contexts-form", "contexts-form-async"])
@pytest.mark.parametrize(
    "body, grants, status",
    [
        # Any one context the body names passes the request-level check; the
        # object lands in "" (its rbac_context), checked after the save.
        pytest.param(
            "name=x&rbac_contexts=A&rbac_contexts=B", ["A"], 403, id="A-B-granted-A"
        ),
        pytest.param("name=x&rbac_contexts=A", ["A"], 403, id="A-granted-A"),
        pytest.param("name=x&rbac_contexts=B", ["A"], 403, id="B-granted-A"),
        pytest.param(
            "name=x&rbac_contexts=B", ["", "A"], 201, id="B-granted-default-and-A"
        ),
        pytest.param(
            "name=x&rbac_contexts=A&rbac_contexts=B",
            ["", "A"],
            201,
            id="A-B-granted-default-and-A",
        ),
    ],
)
def test_contexts_a_form_names_are_checked_where_the_object_lands(
    user, route, body, grants, status, settings
):
    for context in grants:
        grant(user, {"http.POST": [EXAMPLE]}, context)
    client = form_client(user, settings)

    response = client.post(f"/ninja/{route}/", body, content_type=URLENCODED)

    assert response.status_code == status, response.content
    created = ExampleAccessControlledModel.objects.filter(name="x")
    assert [row.rbac_context for row in created] == ([""] if status == 201 else [])


@pytest.mark.parametrize(
    "body, status",
    [
        pytest.param("name=x&rbac_context=", 201, id="named-x"),
        pytest.param("name=y&rbac_context=", 403, id="named-y"),
    ],
)
def test_a_condition_reads_a_form_field_given_once_as_its_value(
    user, body, status, settings
):
    # (Given twice, it is refused before any condition: see #56's tests.)
    grant(user, {"http.POST": {EXAMPLE: {"condition": "name == 'x'"}}}, "")
    client = form_client(user, settings)

    response = client.post("/ninja/form/", body, content_type=URLENCODED)

    assert response.status_code == status, response.content


@pytest.mark.parametrize("route", ["plain", "async"])
@pytest.mark.parametrize(
    "body",
    [
        {**INTO_B, "rbac_contexts": [""]},
        {**INTO_B, "rbac_contexts": ""},
        {**INTO_B, "rbac_contexts": ["", "B"]},
    ],
)
def test_rbac_contexts_do_not_open_the_default_gate(user, item, route, body):
    # rbac_load alone (no save_checked) checks the written column, rbac_context:
    # a body's rbac_contexts (which the schema ignores) is no way past it.
    response = put(user, route, item, json.dumps(body))

    assert_refused(response, item, 403, "permission_denied")


def test_form_rbac_contexts_do_not_open_the_default_gate(user, item, settings):
    client = form_client(user, settings)

    response = client.generic(
        "PUT",
        f"/ninja/form/{item.pk}/",
        "rbac_context=B&name=x&rbac_contexts=",
        content_type=URLENCODED,
    )

    assert_refused(response, item, 403, "permission_denied")


@pytest.mark.parametrize(
    "body, status",
    [
        ({"name": "x", "rbac_contexts": ["A"]}, 200),
        ({"name": "x", "rbac_contexts": ["B", "A"]}, 200),
        ({"name": "x", "rbac_contexts": ["B"]}, 403),
        # Writes no context: rbac_load alone (post_save_checked=False) refuses
        # it (an empty list), as its handler might write a default context.
        ({"name": "x"}, 403),
    ],
)
def test_a_contexts_from_naming_rbac_contexts_lets_any_one_pass(user, body, status):
    # A model writing several contexts names them in its own contexts_from:
    # any one allowed passes the request-level check; save_checked then checks
    # the object where it lands (here, it stays in A).
    grant(user, {"http.PUT": [EXAMPLE], "http.GET": [EXAMPLE]}, "A")
    item = ExampleAccessControlledModel.objects.create(name="a", rbac_context="A")

    response = put(user, "multi", item, json.dumps(body))

    assert response.status_code == status, response.content
    item.refresh_from_db()
    assert item.name == ("x" if status == 200 else "a")


@pytest.mark.parametrize("route", ["plain", "saved"])
@pytest.mark.parametrize(
    "contexts, status",
    [
        (["B", "C"], 403),  # writes neither "" nor anything the user may write
        (["", "B"], 200),  # writes "" too: any one of its contexts suffices
    ],
)
def test_the_documented_multi_context_contexts_from(user, route, contexts, status):
    # May PUT only in "". The example names only the contexts the body writes:
    # no "" default opens the request-level check for a body that doesn't
    # write it, on rbac_load alone too; save_checked then checks where the
    # object lands.
    grant(user, {"http.PUT": [MULTI], "http.GET": [MULTI]}, "")
    obj = ExampleWithMultipleContexts.objects.create(context_1="", context_2="")
    client = Client()
    client.force_login(user)

    response = client.generic(
        "PUT",
        f"/ninja/contexts/{route}/{obj.pk}/",
        json.dumps({"rbac_contexts": contexts}),
        content_type="application/json",
    )

    assert response.status_code == status, response.content
    obj.refresh_from_db()
    assert obj.rbac_contexts == (contexts if status == 200 else ["", ""])


def patch(user, route, item, body):
    client = Client()
    client.force_login(user)
    return client.generic(
        "PATCH",
        f"/ninja/{route}/{item.pk}/",
        json.dumps(body),
        content_type="application/json",
        headers={"If-Match": "*"},
    )


@pytest.mark.parametrize(
    "body, status, code",
    [
        ({"rbac_context": "B"}, 403, "permission_denied"),
        ({"rbac_context": "__x"}, 400, "reserved_rbac_context"),
        ({"rbac_context": "__SOME_CONTEXT__"}, 400, "reserved_rbac_context"),
        ({"rbac_context": "*"}, 400, "reserved_rbac_context"),
    ],
)
def test_a_patch_through_rbac_load_alone_checks_its_destination(
    user, body, status, code
):
    # rbac_load alone (no save_checked): a PATCH that writes rbac_context is
    # checked in it (after the lookup, as DRF's post-save check is), and a
    # reserved one is refused.
    grant(user, {"http.PATCH": [EXAMPLE], "http.GET": [EXAMPLE]}, "")
    item = ExampleAccessControlledModel.objects.create(name="a", rbac_context="")

    response = patch(user, "plain", item, body)

    assert_refused(response, item, status, code)


def test_a_patch_without_rbac_context_keeps_the_objects(user):
    grant(user, {"http.PATCH": [EXAMPLE], "http.GET": [EXAMPLE]}, "A")
    item = ExampleAccessControlledModel.objects.create(name="a", rbac_context="A")

    response = patch(user, "plain", item, {"name": "x"})

    assert response.status_code == 200, response.content
    item.refresh_from_db()
    assert (item.rbac_context, item.name) == ("A", "x")


@pytest.mark.parametrize("route", ["plain", "async"])
@pytest.mark.parametrize("context", ["__SOME_CONTEXT__", "__x", "*"])
def test_a_reserved_context_is_refused_before_the_save(user, item, route, context):
    # Every grant is also in __SOME_CONTEXT__: a body naming it (or another
    # reserved context) must not pass the request-level check.
    response = put(user, route, item, json.dumps({**INTO_B, "rbac_context": context}))

    assert_refused(response, item, 400, "reserved_rbac_context")


@pytest.mark.parametrize(
    "route, body, status",
    [
        # contexts_from returns the contexts the body writes, or None.
        ("contract", {"name": "x"}, 200),
        ("contract", {"rbac_context": "B"}, 403),
        ("contract", {"rbac_context": ""}, 403),
        # One that names "" for a body without context fields declares that it
        # writes "": checked there, always (no comparison with an empty body).
        ("defaulting", {"name": "x"}, 403),
        ("defaulting", {"rbac_context": ""}, 403),
    ],
)
def test_a_patch_is_destination_checked_in_what_contexts_from_says_it_writes(
    user, route, body, status
):
    grant(user, {"http.PATCH": [EXAMPLE], "http.GET": [EXAMPLE]}, "A")
    item = ExampleAccessControlledModel.objects.create(name="a", rbac_context="A")

    response = patch(user, route, item, body)

    assert response.status_code == status, response.content
    item.refresh_from_db()
    assert item.rbac_context == "A"


def test_a_wrapped_default_contexts_from_behaves_as_the_default(user):
    # No identity check decides the PUT's semantics: a wrapped default
    # (functools.partial) checks a PUT omitting rbac_context in "" too.
    grant(user, {"http.PUT": [EXAMPLE], "http.GET": [EXAMPLE]}, "A")
    item = ExampleAccessControlledModel.objects.create(name="a", rbac_context="A")

    response = put(user, "wrapped", item, json.dumps({"name": "x"}))

    assert response.status_code == 403, response.content
    item.refresh_from_db()
    assert (item.rbac_context, item.name) == ("A", "a")


@pytest.mark.parametrize("route", ["plain", "async"])
def test_a_put_omitting_rbac_context_is_checked_in_the_default_on_rbac_load(
    user, route
):
    # rbac_load alone: the handler writes the payload's default rbac_context
    # ("") for a body that omits it, so the PUT is checked in "" (no grant
    # there: 403, nothing moved), not as keeping the object's context.
    grant(user, {"http.PUT": [EXAMPLE], "http.GET": [EXAMPLE]}, "A")
    item = ExampleAccessControlledModel.objects.create(name="a", rbac_context="A")

    response = put(user, route, item, json.dumps({"name": "x"}))

    assert response.status_code == 403, response.content
    item.refresh_from_db()
    assert (item.rbac_context, item.name) == ("A", "a")


# A field given more than once that a single-valued Form parameter reads is
# refused (400) before anything is checked or written (#56): ninja reads one of
# its values (the last), so a negated condition (!=), true of the list of all
# of them, would let the forbidden one through. A declared list field may be
# repeated: each of its values is authorized.

NOT_SECRET = {"condition": "rbac_context != 'secret'"}
NOT_RESTRICTED = {"condition": "name != 'restricted'"}


def _form(fields):
    """`fields`, a list of (name, value) pairs, as each encoding sends them."""
    multipart = {}
    for name, value in fields:
        multipart.setdefault(name, []).append(value)
    return {
        "urlencoded": ("&".join(f"{n}={v}" for n, v in fields), URLENCODED),
        "multipart": (encode_multipart(BOUNDARY, multipart), MULTIPART),
    }


ENCODINGS = ["urlencoded", "multipart"]
MULTIPART = f"multipart/form-data; boundary={BOUNDARY}"


def assert_repeated_refused(response, *names):
    assert response.status_code == 400, response.content
    problem = json.loads(response.content)
    assert problem["code"] == "invalid"
    assert sorted(problem["errors"]) == sorted(names)
    for name in names:
        assert problem["errors"][name] == [
            {
                "code": "invalid",
                "message": "A single value is expected; the field was given more "
                "than once.",
            }
        ]


@pytest.mark.parametrize("encoding", ENCODINGS)
@pytest.mark.parametrize("route", ["form", "form-async"])
def test_a_repeated_field_that_a_negated_condition_forbids_is_refused(
    user, settings, route, encoding
):
    grant(user, {"http.POST": {EXAMPLE: NOT_SECRET}}, "*")
    client = form_client(user, settings)
    body, content_type = _form(
        [("name", "x"), ("rbac_context", "secret"), ("rbac_context", "secret")]
    )[encoding]

    response = client.post(f"/ninja/{route}/", body, content_type=content_type)

    assert_repeated_refused(response, "rbac_context")
    assert not ExampleAccessControlledModel.objects.exists()


@pytest.mark.parametrize("encoding", ENCODINGS)
@pytest.mark.parametrize("route", ["form", "form-async"])
def test_a_repeated_name_that_a_negated_condition_forbids_is_refused(
    user, settings, route, encoding
):
    grant(user, {"http.PUT": {EXAMPLE: NOT_RESTRICTED}, "http.GET": [EXAMPLE]}, "A")
    item = ExampleAccessControlledModel.objects.create(name="a", rbac_context="A")
    client = form_client(user, settings)
    body, content_type = _form(
        [("name", "restricted"), ("name", "restricted"), ("rbac_context", "A")]
    )[encoding]

    response = client.generic(
        "PUT", f"/ninja/{route}/{item.pk}/", body, content_type=content_type
    )

    assert_repeated_refused(response, "name")
    item.refresh_from_db()
    assert (item.rbac_context, item.name) == ("A", "a")


@pytest.mark.parametrize("encoding", ENCODINGS)
@pytest.mark.parametrize(
    "fields, status",
    [
        pytest.param([("name", "x"), ("rbac_context", "public")], 201, id="allowed"),
        pytest.param([("name", "x"), ("rbac_context", "secret")], 403, id="forbidden"),
    ],
)
def test_a_field_given_once_is_checked_as_before(
    user, settings, encoding, fields, status
):
    grant(user, {"http.POST": {EXAMPLE: NOT_SECRET}}, "*")
    client = form_client(user, settings)
    body, content_type = _form(fields)[encoding]

    response = client.post("/ninja/form/", body, content_type=content_type)

    assert response.status_code == status, response.content
    stored = list(ExampleAccessControlledModel.objects.values_list("rbac_context"))
    assert stored == ([("public",)] if status == 201 else [])


NO_SECRET_TAG = {"condition": "!('secret' in tags)"}


@pytest.mark.parametrize("encoding", ENCODINGS)
@pytest.mark.parametrize(
    "tags, status",
    [
        pytest.param(["a", "b"], 201, id="a-and-b"),
        pytest.param(["a", "secret"], 403, id="a-and-secret"),
        pytest.param(["secret", "a"], 403, id="secret-and-a"),
    ],
)
def test_a_repeated_list_field_is_read_and_checked_with_every_value(
    user, settings, encoding, tags, status
):
    # tags is a list parameter: repeating it is no error, and a condition
    # sees every value given.
    grant(user, {"http.POST": {EXAMPLE: NO_SECRET_TAG}}, "A")
    client = form_client(user, settings)
    body, content_type = _form(
        [("name", "x"), ("rbac_context", "A"), *[("tags", t) for t in tags]]
    )[encoding]

    response = client.post("/ninja/tags-form/", body, content_type=content_type)

    assert response.status_code == status, response.content
    created = ExampleAccessControlledModel.objects.filter(name="x")
    assert [row.rbac_context for row in created] == (["A"] if status == 201 else [])


@pytest.mark.parametrize("encoding", ENCODINGS)
def test_several_repeated_fields_are_each_named(user, settings, encoding):
    grant(user, {"http.POST": [EXAMPLE]}, "*")
    client = form_client(user, settings)
    body, content_type = _form(
        [("name", "x"), ("name", "y"), ("rbac_context", "A"), ("rbac_context", "A")]
    )[encoding]

    response = client.post("/ninja/form/", body, content_type=content_type)

    assert_repeated_refused(response, "name", "rbac_context")
    assert not ExampleAccessControlledModel.objects.exists()


@pytest.mark.parametrize("who", ["anonymous", "ungranted"])
@pytest.mark.parametrize("exists", [True, False], ids=["existing", "missing"])
def test_a_repeated_field_is_refused_alike_whoever_and_whatever_object(
    user, settings, who, exists
):
    # Read before any check or lookup: the same 400 for an object that exists
    # (hidden or not) and one that does not, so it tells nothing of either.
    item = ExampleAccessControlledModel.objects.create(name="a", rbac_context="A")
    pk = item.pk if exists else item.pk + 1000
    client = form_client(user, settings)
    if who == "anonymous":
        client.logout()

    response = client.generic(
        "PUT",
        f"/ninja/form/{pk}/",
        "name=x&name=x&rbac_context=A",
        content_type=URLENCODED,
    )

    assert_repeated_refused(response, "name")
    item.refresh_from_db()
    assert item.name == "a"


def test_a_repeated_query_parameter_is_read_as_by_ninja():
    response = Client().get("/ninja/query/?tag=a&tag=b&tags=c&tags=d")

    assert response.status_code == 200, response.content
    assert response.json() == {"tag": "b", "tags": ["c", "d"]}


def test_the_parser_refuses_a_repeated_field_with_ninjas_validation_error(rf):
    from ninja.errors import ValidationError

    from scoped_rbac.ninja.blocks import RbacBodyParser

    request = rf.post("/", "name=x&name=y", content_type=URLENCODED)

    with pytest.raises(ValidationError) as raised:
        RbacBodyParser().parse_querydict(request.POST, [], request)
    assert [e["loc"] for e in raised.value.errors] == [("form", "name")]


REPEATED_MESSAGE = "A single value is expected; the field was given more than once."


@pytest.mark.parametrize("uniform", [True, False], ids=["uniform-400", "native-422"])
def test_a_repeated_form_field_is_answered_by_each_error_style(
    user, settings, monkeypatch, uniform
):
    # Our 400 problem, or (UNIFORM_ERRORS off when the API is built) ninja's
    # own 422, through a request.
    import types
    import uuid

    from django.test import override_settings

    from scoped_rbac import conf

    monkeypatch.setattr(
        conf,
        "RESOLVED_SETTINGS",
        conf.Settings([{"UNIFORM_ERRORS": {"ninja": uniform}}]),
    )
    styled = NinjaAPI(urls_namespace=f"test-ninja-repeated-{uuid.uuid4().hex}")

    @styled.post("/form/")
    @described(Entity())
    def styled_form(request, payload: Form[ExampleIn]):
        return {"name": payload.name}

    install_error_handlers(styled)
    urls = types.ModuleType("styled_urls")
    urls.urlpatterns = [path("styled/", styled.urls)]

    with override_settings(ROOT_URLCONF=urls):
        response = form_client(user, settings).post(
            "/styled/form/", "name=x&name=y&rbac_context=", content_type=URLENCODED
        )

    if uniform:
        assert response.status_code == 400, response.content
        assert json.loads(response.content)["errors"] == {
            "name": [{"code": "invalid", "message": REPEATED_MESSAGE}]
        }
    else:
        assert response.status_code == 422, response.content
        assert json.loads(response.content) == {
            "detail": [
                {"type": "repeated", "loc": ["form", "name"], "msg": REPEATED_MESSAGE}
            ]
        }


# Reading a query parameter reads no form (#56's refusal looks only at a form
# already read): a body read after it is read as before.


def _multipart(fields):
    return encode_multipart(BOUNDARY, fields), MULTIPART


def test_a_query_parameter_before_a_body_parameter_reads_no_form(multipart_parses):
    body, content_type = _multipart({"payload": json.dumps({"name": "x"})})

    response = Client(raise_request_exception=False).post(
        "/ninja/query-body/?q=1", body, content_type=content_type
    )

    # The body is read as JSON (as DRF reads only JSON): 415, as before.
    assert response.status_code == 415, response.content
    assert json.loads(response.content)["code"] == "unsupported_media_type"
    assert multipart_parses == []


@pytest.mark.parametrize(
    "body",
    [
        pytest.param(b"--not-a-multipart-body", id="malformed"),
        pytest.param(
            _multipart({"file": io.BytesIO(b"x" * (4 * 1024 * 1024))})[0],
            id="with-a-large-file",
        ),
    ],
)
def test_a_query_only_write_reads_no_form(body, multipart_parses):
    response = Client(raise_request_exception=False).post(
        "/ninja/query-only/?q=1", body, content_type=MULTIPART
    )

    assert response.status_code == 200, response.content
    assert response.json() == {"q": "1"}
    assert multipart_parses == []


# Each value of a repeated rbac_context is checked as the object written in it
# (#56): a negated condition reads that value, not the list of them.


def _stored_contexts():
    return sorted(
        ExampleAccessControlledModel.objects.values_list("rbac_context", flat=True)
    )


@pytest.mark.parametrize("encoding", ENCODINGS)
@pytest.mark.parametrize(
    "contexts, stored",
    [
        pytest.param(["public", "secret"], [], id="public-and-secret"),
        pytest.param(["secret", "public"], [], id="secret-and-public"),
        pytest.param(["public", "other"], ["other", "public"], id="public-and-other"),
    ],
)
def test_each_context_of_a_form_list_is_checked_as_its_object(
    user, settings, encoding, contexts, stored
):
    grant(user, {"http.POST": {EXAMPLE: NOT_SECRET}}, "*")
    client = form_client(user, settings)
    body, content_type = _form(
        [("name", "x"), *[("rbac_context", c) for c in contexts]]
    )[encoding]

    response = client.post("/ninja/each-context/", body, content_type=content_type)

    assert response.status_code == (201 if stored else 403), response.content
    assert _stored_contexts() == stored


@pytest.mark.parametrize(
    "contexts, stored",
    [
        pytest.param(["secret"], [], id="secret"),
        pytest.param(["secret", "secret"], [], id="secret-twice"),
        pytest.param(["public", "secret"], [], id="public-and-secret"),
        pytest.param(["public"], ["public"], id="public"),
    ],
)
def test_each_context_of_a_json_list_is_checked_as_its_object(user, contexts, stored):
    grant(user, {"http.POST": {EXAMPLE: NOT_SECRET}}, "*")
    client = Client()
    client.force_login(user)

    response = client.post(
        "/ninja/each-context-json/",
        json.dumps({"name": "x", "rbac_context": contexts}),
        content_type="application/json",
    )

    assert response.status_code == (201 if stored else 403), response.content
    assert _stored_contexts() == stored


# A list Form field given once is the list of its one value, as ninja reads it
# (#56): a condition on the list (tags != ['restricted']) reads that list.

NOT_RESTRICTED_TAGS = {"condition": "tags != ['restricted']"}


@pytest.mark.parametrize("encoding", ENCODINGS)
@pytest.mark.parametrize(
    "tags, status",
    [
        pytest.param(["restricted"], 403, id="restricted-once"),
        pytest.param(["a"], 201, id="a-once"),
        pytest.param(["restricted", "a"], 201, id="restricted-and-a"),
    ],
)
def test_a_list_field_given_once_is_a_list_on_create(
    user, settings, encoding, tags, status
):
    grant(user, {"http.POST": {EXAMPLE: NOT_RESTRICTED_TAGS}}, "A")
    client = form_client(user, settings)
    body, content_type = _form(
        [("name", "x"), ("rbac_context", "A"), *[("tags", t) for t in tags]]
    )[encoding]

    response = client.post("/ninja/tags-form/", body, content_type=content_type)

    assert response.status_code == status, response.content
    assert _stored_contexts() == (["A"] if status == 201 else [])


@pytest.mark.parametrize("encoding", ENCODINGS)
@pytest.mark.parametrize(
    "tags, status",
    [
        pytest.param(["restricted"], 403, id="restricted-once"),
        pytest.param(["a"], 200, id="a-once"),
    ],
)
def test_a_list_field_given_once_is_a_list_through_rbac_load(
    user, settings, encoding, tags, status
):
    # The object check reads the stored object (named "a", without tags); the
    # request's check reads the form (named "x").
    either = {"condition": "name == 'a' || tags != ['restricted']"}
    grant(user, {"http.PUT": {EXAMPLE: either}, "http.GET": [EXAMPLE]}, "A")
    item = ExampleAccessControlledModel.objects.create(name="a", rbac_context="A")
    client = form_client(user, settings)
    body, content_type = _form(
        [("name", "x"), ("rbac_context", "A"), *[("tags", t) for t in tags]]
    )[encoding]

    response = client.generic(
        "PUT", f"/ninja/tags-form/{item.pk}/", body, content_type=content_type
    )

    assert response.status_code == status, response.content
    item.refresh_from_db()
    assert item.name == ("x" if status == 200 else "a")


@pytest.mark.parametrize("encoding", ENCODINGS)
def test_a_list_rbac_context_given_once_is_checked_as_its_object(
    user, settings, encoding
):
    grant(user, {"http.POST": {EXAMPLE: NOT_SECRET}}, "*")
    client = form_client(user, settings)
    body, content_type = _form([("name", "x"), ("rbac_context", "secret")])[encoding]

    response = client.post("/ninja/each-context/", body, content_type=content_type)

    assert response.status_code == 403, response.content
    assert _stored_contexts() == []


def test_a_form_read_before_its_parameters_gives_a_field_given_once_as_itself(rf):
    # request_content called before ninja reads the Form parameters (which
    # tell its list fields): a field given once is its value, as before.
    from scoped_rbac.ninja import blocks

    request = rf.post(
        "/", "name=x&tags=a&tags=b&rbac_context=A", content_type=URLENCODED
    )
    request_once = rf.post("/", "name=x&tags=a", content_type=URLENCODED)

    assert blocks.request_content(request) == {
        "name": "x",
        "tags": ["a", "b"],
        "rbac_context": "A",
    }
    assert blocks.request_content(request_once) == {"name": "x", "tags": "a"}


# Files are read as by ninja: a file given twice is ninja's last one.


def test_a_repeated_file_is_read_as_by_ninja(user):
    client = Client()
    client.force_login(user)
    body, content_type = _multipart(
        {
            "file": [io.BytesIO(b"x"), io.BytesIO(b"xyz")],
            "name": "n",
            "rbac_context": "B",
        }
    )

    response = client.post("/ninja/upload-form/", body, content_type=content_type)

    assert response.status_code == 200, response.content
    assert response.json() == {"name": "n", "size": 3}


# A form PATCH is checked in its destination (rbac_load), and a field it gives
# twice refused first.


@pytest.mark.parametrize(
    "body, status",
    [
        pytest.param("rbac_context=", 200, id="staying-in-default"),
        pytest.param("rbac_context=B", 403, id="moving-to-B"),
        pytest.param("rbac_context=&rbac_context=", 400, id="default-twice"),
    ],
)
def test_a_form_patch_is_checked_in_its_destination(user, item, settings, body, status):
    grant(user, {"http.PATCH": [EXAMPLE]}, "")
    client = form_client(user, settings)

    response = client.generic(
        "PATCH", f"/ninja/form/{item.pk}/", body, content_type=URLENCODED
    )

    assert response.status_code == status, response.content
    item.refresh_from_db()
    assert item.rbac_context == ""


# A positive condition passes a list rbac_context of values it allows: each
# value is read as its object's rbac_context (#56).


@pytest.mark.parametrize("encoding", ENCODINGS)
@pytest.mark.parametrize(
    "condition",
    [
        pytest.param("rbac_context == 'A'", id="equal"),
        pytest.param("rbac_context in ['A', 'B']", id="in"),
        pytest.param("rbac_context.startsWith('A')", id="startsWith"),
    ],
)
def test_a_positive_condition_passes_a_form_list_given_once(
    user, settings, encoding, condition
):
    grant(user, {"http.POST": {EXAMPLE: {"condition": condition}}}, "*")
    client = form_client(user, settings)
    body, content_type = _form([("name", "x"), ("rbac_context", "A")])[encoding]

    response = client.post("/ninja/each-context/", body, content_type=content_type)

    assert response.status_code == 201, response.content
    assert _stored_contexts() == ["A"]


@pytest.mark.parametrize(
    "contexts, stored",
    [
        pytest.param(["A", "B"], ["A", "B"], id="A-and-B"),
        pytest.param(["A", "C"], [], id="A-and-C"),
    ],
)
def test_a_positive_condition_passes_a_json_list_it_allows(user, contexts, stored):
    grant(
        user, {"http.POST": {EXAMPLE: {"condition": "rbac_context in ['A', 'B']"}}}, "*"
    )
    client = Client()
    client.force_login(user)

    response = client.post(
        "/ninja/each-context-json/",
        json.dumps({"name": "x", "rbac_context": contexts}),
        content_type="application/json",
    )

    assert response.status_code == (201 if stored else 403), response.content
    assert _stored_contexts() == stored


def test_a_reserved_column_of_a_write_writing_no_context_is_refused(user):
    grant(user, {"http.POST": [EXAMPLE]}, "")
    client = Client()
    client.force_login(user)

    response = client.post(
        "/ninja/writes-no-context/",
        json.dumps({"name": "x", "rbac_context": "__SOME_CONTEXT__"}),
        content_type="application/json",
    )

    assert response.status_code == 400, response.content
    assert json.loads(response.content)["code"] == "reserved_rbac_context"
    assert not ExampleAccessControlledModel.objects.exists()


@pytest.mark.parametrize(
    "context",
    [
        pytest.param("__SOME_CONTEXT__", id="some-context"),
        pytest.param("*", id="any-context"),
    ],
)
def test_a_reserved_column_of_a_patch_writing_no_context_is_refused(user, context):
    grant(user, {"http.PATCH": [EXAMPLE], "http.GET": [EXAMPLE]}, "A")
    item = ExampleAccessControlledModel.objects.create(name="a", rbac_context="A")
    client = Client()
    client.force_login(user)

    response = client.patch(
        f"/ninja/patch-writes-no-context/{item.pk}/",
        json.dumps({"rbac_context": context}),
        content_type="application/json",
    )

    assert response.status_code == 400, response.content
    assert json.loads(response.content)["code"] == "reserved_rbac_context"
    item.refresh_from_db()
    assert item.rbac_context == "A"


def test_a_patch_writing_no_context_and_no_column_is_checked_as_before(user):
    grant(user, {"http.PATCH": [EXAMPLE], "http.GET": [EXAMPLE]}, "A")
    item = ExampleAccessControlledModel.objects.create(name="a", rbac_context="A")
    client = Client()
    client.force_login(user)

    response = client.patch(
        f"/ninja/patch-writes-no-context/{item.pk}/",
        json.dumps({"name": "b"}),
        content_type="application/json",
    )

    assert response.status_code == 200, response.content
    item.refresh_from_db()
    assert item.name == "b"
