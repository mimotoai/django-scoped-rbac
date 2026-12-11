import json
import os
import sys
from pathlib import Path

import jsonschema
import pytest
from django.core import checks
from django.test import Client, RequestFactory
from django.urls import clear_url_caches

from scoped_rbac import semantic
from scoped_rbac.permissions import build_policy
from scoped_rbac.policy import RootPolicy, policy_from_json

from .core.test_conformance import CASES

DATA = Path(semantic.__file__).parent / "semantic_data"
ROLE_IRI = "rbac.Role"
ALL_IRIS = [
    "rbac.Role",
    "rbac.RoleAssignment",
    "rbac.Policy",
    "rbac.Role.list",
    "rbac.RoleAssignment.list",
]


def validator(iri):
    return jsonschema.Draft202012Validator(semantic.schema_for(iri))


@pytest.fixture
def clean_registry(monkeypatch):
    monkeypatch.setattr(semantic, "_explicit_schemas", dict(semantic._explicit_schemas))
    monkeypatch.setattr(
        semantic, "_generated_schemas", dict(semantic._generated_schemas)
    )
    monkeypatch.setattr(semantic, "_contexts", dict(semantic._contexts))
    monkeypatch.setattr(semantic, "served_by", {})


def test_shipped_files_exist():
    for iri in ALL_IRIS:
        assert (DATA / f"{iri}.schema.json").is_file()
        assert (DATA / f"{iri}.context.jsonld").is_file()


@pytest.mark.parametrize("iri", ALL_IRIS)
def test_shipped_schemas_are_valid_json_schema(iri):
    jsonschema.Draft202012Validator.check_schema(semantic.schema_for(iri))


def test_list_variants_are_scrudful_collections():
    from scrudful.collection import collection_context, collection_schema

    for item in ("rbac.Role", "rbac.RoleAssignment"):
        assert semantic.schema_for(f"{item}.list") == collection_schema(
            f"{item}.json", title=f"{item} list"
        )
        assert semantic.context_for(f"{item}.list") == collection_context(
            f"{item}.jsonld", vocabulary=semantic.VOCABULARY
        )


def test_role_representation_validates_against_shipped_schema():
    v = validator("rbac.Role")
    role = {"url": "http://t/roles/1/", "rbac_context": "c", "definition": {"a": 1}}
    v.validate(role)
    v.validate({k: role[k] for k in ("rbac_context", "definition")})  # write shape
    for bad in (
        {**role, "extra": 1},
        {**role, "definition": "x"},
        {**role, "rbac_context": 3},
    ):
        assert not v.is_valid(bad)


def test_role_assignment_representation_validates():
    v = validator("rbac.RoleAssignment")
    ra = {
        "url": "http://t/ra/1/",
        "rbac_context": "c",
        "user": "urn:scoped-rbac:user:1",
        "role": "http://t/roles/1/",
    }
    v.validate(ra)
    v.validate({k: ra[k] for k in ("rbac_context", "user", "role")})
    assert not v.is_valid({**ra, "user": 1})
    assert not v.is_valid({**ra, "extra": 1})


def test_url_is_read_only_in_the_schemas():
    for iri in ("rbac.Role", "rbac.RoleAssignment"):
        assert semantic.schema_for(iri)["properties"]["url"]["readOnly"] is True


def test_policy_to_json_validates_against_shipped_schema():
    v = validator("rbac.Policy")
    wires = [
        RootPolicy().to_json(),
        build_policy([policy_from_json(True)], []).to_json(),
    ]
    wires += [RootPolicy.from_json(c["wire"]).to_json() for c in CASES.values()]
    wires.append(
        build_policy(
            [policy_from_json({"ctx": [{"http.PUT": "status == 'draft'"}]})],
            [(policy_from_json(["http.GET"]), "p1")],
        ).to_json()
    )
    assert len(wires) > 50
    for wire in wires:
        v.validate(wire)
    assert not v.is_valid({"c": {"a": {"t": "yes"}}})
    assert not v.is_valid({"c": {"a": {"t": {"conditions": [{"x": 1}]}}}})


def walk_terms(context):
    for term, definition in context.items():
        if term.startswith("@"):
            continue
        if isinstance(definition, str):
            assert definition == "@id" or definition.startswith("https://")
        else:
            assert isinstance(definition, dict), term
            assert "@id" in definition or "@type" in definition, term


@pytest.mark.parametrize("iri", ALL_IRIS)
def test_contexts_are_valid_json_ld(iri):
    document = semantic.context_for(iri)
    assert set(document) == {"@context"}
    walk_terms(document["@context"])


def test_role_contexts_map_references():
    role = semantic.context_for("rbac.Role")["@context"]
    ra = semantic.context_for("rbac.RoleAssignment")["@context"]
    assert role["url"] == "@id"
    assert role["definition"]["@type"] == "@json"
    assert role["rbac_context"] == semantic.VOCABULARY + "rbacContext"
    assert ra["user"]["@type"] == "@id" and ra["role"]["@type"] == "@id"
    assert semantic.type_for("rbac.Role") == semantic.VOCABULARY + "Role"


def test_schema_and_context_views_serve_media_types():
    client = Client()
    response = client.get("/api/semantic/schemas/rbac.Role.json")
    assert response.status_code == 200
    assert response["Content-Type"].startswith("application/schema+json")
    assert json.loads(response.content) == semantic.schema_for("rbac.Role")
    response = client.get("/api/semantic/contexts/rbac.Role.jsonld")
    assert response.status_code == 200
    assert response["Content-Type"].startswith("application/ld+json")
    assert json.loads(response.content) == semantic.context_for("rbac.Role")


def test_unknown_iri_is_404():
    client = Client()
    assert client.get("/api/semantic/schemas/nope.Thing.json").status_code == 404
    assert client.get("/api/semantic/contexts/nope.Thing.jsonld").status_code == 404


def test_links_are_absolute_urls_of_the_views():
    request = RequestFactory().get("/x")
    assert (
        semantic.schema_link(request, ROLE_IRI)
        == "http://testserver/api/semantic/schemas/rbac.Role.json"
    )
    assert (
        semantic.context_link(request, ROLE_IRI)
        == "http://testserver/api/semantic/contexts/rbac.Role.jsonld"
    )


def test_link_options_per_front_end():
    # Request-free targets, the same with and without a request (scrudful 0.10
    # also calls them in describe mode), which scrudful makes absolute.
    request = RequestFactory().get("/x")
    expected = "/api/semantic/schemas/rbac.Role.json"
    ninja = semantic.link_options(ROLE_IRI, front_end="ninja")
    drf = semantic.link_options(ROLE_IRI, front_end="drf")
    assert ninja["schema_link_or_func"](request, object()) == expected
    assert ninja["schema_link_or_func"](None, None) == expected
    assert drf["schema_link_or_func"](object(), request, pk=1) == expected
    assert drf["schema_link_or_func"](object(), None) == expected
    assert ninja["context_link_or_func"](request, None) == semantic.context_target(
        ROLE_IRI
    )
    assert (
        semantic.context_target(ROLE_IRI) == "/api/semantic/contexts/rbac.Role.jsonld"
    )
    assert semantic.served_by[ROLE_IRI] == {"ninja", "drf"}


def test_explicit_schema_wins_over_generated(clean_registry):
    semantic.register_schema("app.Thing", {"generated": 1}, front_end="drf")
    assert semantic.schema_for("app.Thing") == {"generated": 1}
    semantic.register_schema("app.Thing", lambda: {"explicit": 1})
    semantic.register_schema("app.Thing", {"generated": 2}, front_end="ninja")
    assert semantic.schema_for("app.Thing") == {"explicit": 1}


def test_unknown_registry_lookups_raise_key_error(clean_registry):
    with pytest.raises(KeyError):
        semantic.schema_for("nope")
    with pytest.raises(KeyError):
        semantic.context_for("nope")


def scoped_rbac_errors():
    return [e for e in checks.run_checks(tags=None) if e.id == "scoped_rbac.E001"]


def test_check_e001_when_served_by_both_without_schema(clean_registry):
    semantic.served_by["app.Thing"] = {"drf", "ninja"}
    semantic.register_schema("app.Thing", {}, front_end="drf")
    errors = scoped_rbac_errors()
    assert len(errors) == 1
    assert "app.Thing" in errors[0].msg
    assert "served by both DRF and ninja" in errors[0].msg

    semantic.register_schema("app.Thing", {})
    assert scoped_rbac_errors() == []


def test_check_e001_ignores_single_front_end(clean_registry):
    semantic.served_by["app.Thing"] = {"drf"}
    assert scoped_rbac_errors() == []


def e002_errors():
    return [e for e in checks.run_checks(tags=None) if e.id == "scoped_rbac.E002"]


def test_check_e002_when_semantic_urls_are_not_mounted(
    clean_registry, settings, monkeypatch
):
    import sys
    import types

    from django.urls import path

    module = types.ModuleType("tests.urls_without_semantic")
    module.urlpatterns = [path("x/", lambda request: None)]
    monkeypatch.setitem(sys.modules, "tests.urls_without_semantic", module)
    settings.ROOT_URLCONF = "tests.urls_without_semantic"
    try:
        # Nothing served: nothing to link.
        assert e002_errors() == []
        semantic.served_by["app.Thing"] = {"drf"}
        (error,) = e002_errors()
        assert "scoped_rbac.semantic_urls is not in the URLconf" in error.msg
    finally:
        clear_url_caches()


def test_check_e002_passes_when_mounted(clean_registry):
    semantic.served_by["app.Thing"] = {"drf"}
    assert e002_errors() == []


def test_check_e002_survives_a_broken_urlconf(clean_registry, settings):
    from scoped_rbac.checks import check_semantic_urls_mounted

    semantic.served_by["app.Thing"] = {"drf"}
    settings.ROOT_URLCONF = "tests.no_such_urls"
    try:
        assert check_semantic_urls_mounted(None) == []
        del settings.ROOT_URLCONF
        assert check_semantic_urls_mounted(None) == []
    finally:
        clear_url_caches()


def test_registered_context_url_is_linked_not_served(clean_registry):
    semantic.register_context("app.Thing", "https://example.com/ctx/thing.jsonld")
    request = RequestFactory().get("/x")
    assert (
        semantic.context_link(request, "app.Thing")
        == "https://example.com/ctx/thing.jsonld"
    )
    assert semantic.context_for("app.Thing") == "https://example.com/ctx/thing.jsonld"
    response = Client().get("/api/semantic/contexts/app.Thing.jsonld")
    assert response.status_code == 404


def test_front_end_is_required_and_validated(clean_registry):
    with pytest.raises(TypeError):
        semantic.link_options("app.Thing")
    with pytest.raises(ValueError):
        semantic.link_options("app.Thing", front_end="flask")
    with pytest.raises(ValueError):
        semantic.register_schema("app.Thing", {}, front_end="flask")
    assert "app.Thing" not in semantic.served_by


def test_iris_with_slash_are_rejected(clean_registry):
    with pytest.raises(ValueError):
        semantic.register_schema("a/b", {})
    with pytest.raises(ValueError):
        semantic.register_context("a/b", {})


def test_check_survives_a_broken_urlconf(clean_registry, settings):
    from scoped_rbac.checks import check_schemas_registered

    settings.ROOT_URLCONF = "tests.no_such_urls"
    try:
        assert check_schemas_registered(None) == []
        del settings.ROOT_URLCONF
        assert check_schemas_registered(None) == []
    finally:
        clear_url_caches()


def vocabulary_iris(node):
    if isinstance(node, str):
        if node.startswith("http"):
            yield node
    elif isinstance(node, dict):
        for value in node.values():
            yield from vocabulary_iris(value)


@pytest.mark.parametrize("iri", ALL_IRIS)
def test_contexts_use_the_vocabulary_constant(iri, monkeypatch):
    monkeypatch.setattr(semantic, "VOCABULARY", "https://example.test/v#")
    terms = list(vocabulary_iris(semantic.context_for(iri)))
    assert terms
    assert all(t.startswith("https://example.test/v#") or "{" not in t for t in terms)
    assert not any("w3id.org" in t or "{VOCAB}" in t for t in terms)
    response = Client().get(f"/api/semantic/contexts/{iri}.jsonld")
    assert b"w3id.org" not in response.content


@pytest.mark.skipif(
    not os.environ.get("SCOPED_RBAC_BUILD_TESTS"),
    reason="runs a real `uv build` (slow, may need the network): "
    "set SCOPED_RBAC_BUILD_TESTS=1",
)
def test_wheel_ships_the_data_files(tmp_path):
    import shutil
    import subprocess
    import zipfile

    uv = shutil.which("uv")
    if uv is None:
        pytest.fail("uv is not available to build the wheel")
    root = Path(__file__).parent.parent
    build = subprocess.run(
        [uv, "build", "--wheel", "-q", "--out-dir", str(tmp_path)],
        cwd=root,
        capture_output=True,
        text=True,
    )
    assert build.returncode == 0, build.stderr
    (wheel,) = tmp_path.glob("*.whl")
    names = set(zipfile.ZipFile(wheel).namelist())
    for path in DATA.iterdir():
        assert f"scoped_rbac/semantic_data/{path.name}" in names
    assert "scoped_rbac/ninja/__init__.py" in names
    assert "scoped_rbac/ninja/crud.py" in names


# The list documents of a resource that registers none: derived from the item's.


def without_shipped_lists():
    for iri in ("rbac.Role.list", "rbac.RoleAssignment.list"):
        semantic._explicit_schemas.pop(iri)
        semantic._contexts.pop(iri)


@pytest.mark.parametrize("item", ["rbac.Role", "rbac.RoleAssignment"])
def test_derived_list_documents_are_the_shipped_ones(clean_registry, item):
    without_shipped_lists()
    shipped_context = json.loads(
        (DATA / f"{item}.list.context.jsonld")
        .read_text()
        .replace("{VOCAB}", semantic.VOCABULARY)
    )

    assert semantic.schema_for(f"{item}.list") == json.loads(
        (DATA / f"{item}.list.schema.json").read_text()
    )
    assert semantic.context_for(f"{item}.list") == shipped_context


def test_list_documents_derive_from_a_generated_schema_and_a_hosted_context(
    clean_registry,
):
    from scrudful.collection import collection_context, collection_schema

    semantic.register_schema("app.Thing", {"generated": 1}, front_end="ninja")
    semantic.register_context("app.Thing", "https://example.com/ctx/thing.jsonld")

    assert semantic.schema_for("app.Thing.list") == collection_schema(
        "app.Thing.json", title="app.Thing list"
    )
    assert semantic.context_for("app.Thing.list") == collection_context(
        "https://example.com/ctx/thing.jsonld", vocabulary=semantic.VOCABULARY
    )
    # Served, not linked elsewhere: the list's context is a document.
    request = RequestFactory().get("/x")
    assert semantic.context_link(request, "app.Thing.list") == (
        "http://testserver/api/semantic/contexts/app.Thing.list.jsonld"
    )


def test_registered_list_documents_win_over_derived_ones(clean_registry):
    semantic.register_schema("app.Thing", {"item": 1})
    semantic.register_context("app.Thing", {"@context": {}})
    semantic.register_schema("app.Thing.list", {"list": 1}, front_end="drf")
    semantic.register_context("app.Thing.list", {"@context": {"list": "@id"}})

    assert semantic.schema_for("app.Thing.list") == {"list": 1}
    assert semantic.context_for("app.Thing.list") == {"@context": {"list": "@id"}}


def test_list_documents_need_the_item_documents(clean_registry):
    semantic.register_schema("app.Schema", {})
    semantic.register_context("app.Context", {"@context": {}})

    for missing in ("app.Context.list", "nope.list", "app.Schema.list.list"):
        with pytest.raises(KeyError):
            semantic.schema_for(missing)
    for missing in ("app.Schema.list", "nope.list", "app.Context.list.list"):
        with pytest.raises(KeyError):
            semantic.context_for(missing)


def test_check_e001_accepts_a_list_derived_from_an_explicit_schema(clean_registry):
    semantic.served_by["app.Thing"] = {"drf", "ninja"}
    semantic.served_by["app.Thing.list"] = {"drf", "ninja"}
    semantic.register_schema("app.Thing", {})

    assert scoped_rbac_errors() == []


@pytest.mark.django_db
def test_a_drf_adopter_list_links_to_served_documents(django_user_model):
    # ExampleDerivedContextModel registers nothing: DRF's generated item schema,
    # and the list's derived from it.
    from scrudful.collection import collection_schema

    from .models import ExampleDerivedContextModel

    iri = ExampleDerivedContextModel.resource_type.iri
    client = Client()
    client.force_login(django_user_model.objects.create_superuser("root"))

    listed = client.get("/api/example-derived-context-models/")
    schema_link = next(
        link.split(";")[0].strip(" <>")
        for link in listed["Link"].split(",")
        if 'rel="describedby"' in link
    )
    assert schema_link == f"http://testserver/api/semantic/schemas/{iri}.list.json"
    response = client.get(schema_link)

    assert response.status_code == 200, response.content
    assert json.loads(response.content) == collection_schema(
        f"{iri}.json", title=f"{iri} list"
    )


@pytest.mark.django_db
def test_a_ninja_adopter_list_documents_are_served(clean_registry):
    from scrudful.collection import collection_context, collection_schema

    from scoped_rbac.ninja import crud_router
    from scoped_rbac.ninja.schemas import RoleIn, RoleOut

    from .models import ExampleAccessControlledModel

    crud_router(
        model=ExampleAccessControlledModel,
        iri="app.Thing",
        schema_in=RoleIn,
        schema_out=RoleOut,
        url_name="thing-detail",
    )
    semantic.register_context("app.Thing", {"@context": {"url": "@id"}})

    schema = Client().get("/api/semantic/schemas/app.Thing.list.json")
    context = Client().get("/api/semantic/contexts/app.Thing.list.jsonld")

    assert schema.status_code == 200, schema.content
    assert json.loads(schema.content) == collection_schema(
        "app.Thing.json", title="app.Thing list"
    )
    assert context.status_code == 200, context.content
    assert json.loads(context.content) == collection_context(
        "app.Thing.jsonld", vocabulary=semantic.VOCABULARY
    )


# The documents are computed once, and a caller cannot change what is served next.


@pytest.fixture
def data_reads(monkeypatch):
    """The shipped data files read, from now on."""
    reads = []
    read_text = Path.read_text

    def counting(self, *args, **kwargs):
        if self.parent == DATA:
            reads.append(self.name)
        return read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", counting)
    return reads


@pytest.mark.parametrize("iri", ALL_IRIS)
def test_shipped_documents_are_read_once(iri, data_reads):
    semantic.schema_for(iri), semantic.context_for(iri)
    data_reads.clear()

    for _ in range(3):
        semantic.schema_for(iri), semantic.context_for(iri)

    assert data_reads == []


@pytest.mark.parametrize("lookup", [semantic.schema_for, semantic.context_for])
@pytest.mark.parametrize("iri", ["rbac.Role", "rbac.Role.list"])
def test_a_caller_cannot_change_the_next_document(lookup, iri):
    first = lookup(iri)
    expected = json.loads(json.dumps(first))
    first["@context" if "@context" in first else "properties"]["x"] = "changed"
    first["changed"] = True

    assert lookup(iri) == expected


def test_drf_generated_schema_is_computed_once(monkeypatch):
    from rest_framework.schemas.openapi import AutoSchema

    from . import rest  # noqa: F401  (registers the viewset's generated schema)
    from .models import ExampleDerivedContextModel

    iri = ExampleDerivedContextModel.resource_type.iri
    assert not semantic.has_explicit_schema(iri)
    first = semantic.schema_for(iri)
    calls = []
    map_serializer = AutoSchema.map_serializer

    def counting(self, serializer):
        calls.append(serializer)
        return map_serializer(self, serializer)

    monkeypatch.setattr(AutoSchema, "map_serializer", counting)
    first["properties"]["changed"] = True

    again = semantic.schema_for(iri)

    assert calls == []
    assert "changed" not in again["properties"]


def test_ninja_generated_schema_is_computed_once(clean_registry, monkeypatch):
    from scoped_rbac.ninja import crud_router
    from scoped_rbac.ninja.schemas import RoleIn, RoleOut

    from .models import ExampleAccessControlledModel

    crud_router(
        model=ExampleAccessControlledModel,
        iri="app.Thing",
        schema_in=RoleIn,
        schema_out=RoleOut,
        url_name="thing-detail",
    )
    from pydantic.json_schema import GenerateJsonSchema

    first = semantic.schema_for("app.Thing")
    expected = RoleOut.model_json_schema()
    calls = []
    generate = GenerateJsonSchema.generate

    def counting(self, *args, **kwargs):
        calls.append(self)
        return generate(self, *args, **kwargs)

    monkeypatch.setattr(GenerateJsonSchema, "generate", counting)
    first["properties"]["changed"] = True

    again = semantic.schema_for("app.Thing")

    assert calls == []
    assert again == expected


def e003_errors():
    return [e for e in checks.run_checks(tags=None) if e.id == "scoped_rbac.E003"]


@pytest.mark.parametrize("value", [0, -5, True, "100", 2.5, None])
def test_check_e003_when_the_conditional_list_limit_is_not_a_positive_int(
    monkeypatch, value
):
    from scoped_rbac import conf

    monkeypatch.setattr(
        conf,
        "RESOLVED_SETTINGS",
        conf.Settings([{"CONDITIONAL_LIST_MAX_ROWS": value}]),
    )

    (error,) = e003_errors()
    assert "CONDITIONAL_LIST_MAX_ROWS" in error.msg


def test_check_e003_passes_with_the_default_and_a_positive_int(monkeypatch):
    from scoped_rbac import conf

    assert e003_errors() == []
    monkeypatch.setattr(
        conf, "RESOLVED_SETTINGS", conf.Settings([{"CONDITIONAL_LIST_MAX_ROWS": 5}])
    )
    assert e003_errors() == []


def test_check_e003_reports_settings_that_cannot_be_imported(monkeypatch):
    from scoped_rbac import conf

    monkeypatch.setattr(
        conf, "RESOLVED_SETTINGS", conf.Settings(["tests.no_such_module.SETTINGS"])
    )

    (error,) = e003_errors()
    assert "no_such_module" in error.msg


def test_check_reports_a_missing_hsr_urls_include(tmp_path):
    # In a fresh process, as manage.py check runs: scoped_rbac's ready()
    # registers scrudful's DRF checks, so scrudful.E003 reports a root URLconf
    # without hsr_urls() before any request (the URLconf imports
    # scrudful.rest_framework only once the checks run, too late to register).
    import subprocess
    import textwrap

    (tmp_path / "no_hsr_urls.py").write_text(
        textwrap.dedent(
            """
            from django.urls import include, path
            import scoped_rbac.urls
            urlpatterns = [
                path("api/", include(scoped_rbac.urls)),
                path("api/semantic/", include("scoped_rbac.semantic_urls")),
            ]
            """
        )
    )
    script = textwrap.dedent(
        """
        import django
        from django.conf import settings
        settings.configure(
            INSTALLED_APPS=[
                "django.contrib.auth", "django.contrib.contenttypes",
                "rest_framework", "scoped_rbac",
            ],
            DATABASES={"default": {"ENGINE": "django.db.backends.sqlite3",
                                   "NAME": ":memory:"}},
            ROOT_URLCONF="no_hsr_urls",
            SCRUDFUL={"BASE_URL": "http://testserver"},
            REST_FRAMEWORK={"DEFAULT_PERMISSION_CLASSES": [
                "scoped_rbac.permissions.IsAuthorized"]},
        )
        django.setup()
        from django.core.management import call_command
        call_command("check")
        """
    )
    result = subprocess.run(
        [sys.executable, "-c", script],
        cwd=tmp_path,
        env={**os.environ, "PYTHONPATH": str(tmp_path)},
        capture_output=True,
        text=True,
        timeout=120,
    )

    assert result.returncode != 0, result.stdout + result.stderr
    assert "scrudful.E003" in result.stderr
