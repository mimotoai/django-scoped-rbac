"""The canonical JSON of Roles and RoleAssignments, with IRIs for references."""

import pytest

from scoped_rbac.models import Role, RoleAssignment

from .helpers import (
    RA_LIST_URL,
    RA_URL,
    ROLE_URL,
    assign,
    client_for,
    make_role,
    scrudful_preconditions,
)

ROLE_LIST_URL = "/api/scoped-rbac/roles/"


def absolute(path):
    return f"http://testserver{path}"


@pytest.fixture
def superuser(django_user_model):
    return django_user_model.objects.create_superuser("su", "su@x.test", "pw")


@pytest.mark.django_db
def test_role_representation(superuser):
    role = make_role({"http.GET": ["rbac.Role"]}, "A")

    detail = client_for(superuser).get(ROLE_URL.format(role.pk))
    listed = client_for(superuser).get(ROLE_LIST_URL)

    expected = {
        "url": absolute(ROLE_URL.format(role.pk)),
        "rbac_context": "A",
        "definition": {"http.GET": ["rbac.Role"]},
    }
    assert detail.status_code == 200, detail.content
    assert detail.json() == expected
    assert list(detail.json()) == ["url", "rbac_context", "definition"]
    assert [entry["content"] for entry in listed.json()["content"]] == [expected]


@pytest.mark.django_db
def test_role_representation_on_create(superuser):
    response = client_for(superuser).post(
        ROLE_LIST_URL, {"rbac_context": "A", "definition": {}}, format="json"
    )

    assert response.status_code == 201, response.content
    role = Role.objects.get()
    assert response.json() == {
        "url": absolute(ROLE_URL.format(role.pk)),
        "rbac_context": "A",
        "definition": {},
    }
    assert response["Location"] == response.json()["url"]


@pytest.mark.django_db
def test_role_assignment_representation(superuser, django_user_model):
    member = django_user_model.objects.create(username="member")
    role = make_role({})
    assignment = assign(member, role, "A")

    detail = client_for(superuser).get(RA_URL.format(assignment.pk))
    listed = client_for(superuser).get(RA_LIST_URL)

    expected = {
        "url": absolute(RA_URL.format(assignment.pk)),
        "rbac_context": "A",
        "user": f"urn:scoped-rbac:user:{member.pk}",
        "role": absolute(ROLE_URL.format(role.pk)),
    }
    assert detail.status_code == 200, detail.content
    assert detail.json() == expected
    assert list(detail.json()) == ["url", "rbac_context", "user", "role"]
    assert [entry["content"] for entry in listed.json()["content"]] == [expected]


@pytest.mark.django_db
def test_role_assignment_list_queries_do_not_grow_per_row(
    superuser, django_user_model, django_assert_max_num_queries
):
    """The references are rendered without a query per assignment."""
    role = make_role({})
    for name in "abcdefgh":
        assign(django_user_model.objects.create(username=name), role, "A")
    client = client_for(superuser)
    client.get(RA_LIST_URL)  # warm caches

    with django_assert_max_num_queries(6):
        response = client.get(RA_LIST_URL)

    assert len(response.json()["content"]) == 8


@pytest.mark.django_db
def test_role_assignment_accepts_iris(superuser, django_user_model):
    member = django_user_model.objects.create(username="member")
    role = make_role({})
    other_role = make_role({})

    created = client_for(superuser).post(
        RA_LIST_URL,
        {
            "rbac_context": "A",
            "user": f"urn:scoped-rbac:user:{member.pk}",
            "role": absolute(ROLE_URL.format(role.pk)),
        },
        format="json",
    )

    assert created.status_code == 201, created.content
    assignment = RoleAssignment.objects.get()
    assert (assignment.user, assignment.role, assignment.rbac_context) == (
        member,
        role,
        "A",
    )
    assert created.json()["url"] == absolute(RA_URL.format(assignment.pk))

    # PATCH accepts any subset of the keys.
    patched = client_for(superuser).patch(
        RA_URL.format(assignment.pk),
        {"role": absolute(ROLE_URL.format(other_role.pk))},
        format="json",
        **scrudful_preconditions(assignment),
    )

    assert patched.status_code == 200, patched.content
    assignment.refresh_from_db()
    assert (assignment.role, assignment.rbac_context) == (other_role, "A")
    assert patched.json()["role"] == absolute(ROLE_URL.format(other_role.pk))


@pytest.mark.django_db
@pytest.mark.parametrize(
    "role_iri",
    [
        "http://example.com/api/scoped-rbac/roles/{pk}/",
        "https://testserver/api/scoped-rbac/roles/{pk}/",
        "http://testserver/api/scoped-rbac/role-assignments/{pk}/",
        "http://testserver/api/scoped-rbac/roles/999/",
        "/api/scoped-rbac/roles/{pk}/",
        "not a url",
        "",
    ],
)
def test_role_assignment_rejects_bad_role_iri_with_400(
    superuser, django_user_model, role_iri
):
    member = django_user_model.objects.create(username="member")
    role = make_role({})
    role_iri = role_iri.format(pk=role.pk)

    response = client_for(superuser).post(
        RA_LIST_URL,
        {
            "rbac_context": "A",
            "user": f"urn:scoped-rbac:user:{member.pk}",
            "role": role_iri,
        },
        format="json",
    )

    assert response.status_code == 400, response.content
    # scoped-rbac's own error (code scoped_rbac_invalid) keeps its message.
    assert response.json()["errors"] == {
        "role": [{"code": "invalid", "message": "Not a role of this API."}]
    }
    assert not RoleAssignment.objects.exists()


@pytest.mark.django_db
@pytest.mark.parametrize(
    "user_iri", ["urn:scoped-rbac:user:999", "http://testserver/api/users/1/", ""]
)
def test_role_assignment_rejects_bad_user_iri_with_400(superuser, user_iri):
    role = make_role({})

    response = client_for(superuser).post(
        RA_LIST_URL,
        {
            "rbac_context": "A",
            "user": user_iri,
            "role": absolute(ROLE_URL.format(role.pk)),
        },
        format="json",
    )

    assert response.status_code == 400, response.content
    assert response.json()["errors"] == {
        "user": [{"code": "invalid", "message": "Not a user of this API."}]
    }
    assert not RoleAssignment.objects.exists()


@pytest.mark.django_db
@pytest.mark.parametrize(
    "value, code", [(7, "invalid"), ({"pk": 1}, "invalid"), (None, "null")]
)
def test_role_assignment_rejects_non_string_references(
    superuser, django_user_model, value, code
):
    """A reference that is not a string fails like any DRF string field."""
    response = client_for(superuser).post(
        RA_LIST_URL,
        {"rbac_context": "A", "user": value, "role": value},
        format="json",
    )

    assert response.status_code == 400, response.content
    errors = response.json()["errors"]
    assert {key: [e["code"] for e in values] for key, values in errors.items()} == {
        "user": [code],
        "role": [code],
    }


@pytest.mark.django_db
def test_role_assignment_requires_user_and_role_on_create(superuser):
    response = client_for(superuser).post(
        RA_LIST_URL, {"rbac_context": "A"}, format="json"
    )

    assert response.status_code == 400, response.content
    errors = response.json()["errors"]
    assert set(errors) == {"user", "role"}
    assert {values[0]["code"] for values in errors.values()} == {"required"}


@pytest.mark.django_db
def test_url_is_read_only(superuser):
    role = make_role({}, "A")

    response = client_for(superuser).post(
        ROLE_LIST_URL,
        {
            "url": absolute(ROLE_URL.format(role.pk)),
            "rbac_context": "B",
            "definition": {},
        },
        format="json",
    )

    assert response.status_code == 201, response.content
    assert response.json()["url"] != absolute(ROLE_URL.format(role.pk))
    role.refresh_from_db()
    assert role.rbac_context == "A"


@pytest.mark.django_db
@pytest.mark.parametrize("model", ["role", "assignment"])
def test_save_refreshes_etag_and_modified_at(django_user_model, model):
    role = make_role({})
    obj = (
        role
        if model == "role"
        else assign(django_user_model.objects.create(username="m"), role, "A")
    )
    created_etag, created_at = obj.etag, obj.modified_at

    # The helpers pass explicit values; save replaces them.
    assert created_etag not in ("r", "a")
    assert len(created_etag) == 32
    stored = type(obj).objects.get(pk=obj.pk)
    assert (stored.etag, stored.modified_at) == (created_etag, created_at)

    obj.rbac_context = "B"
    obj.save()

    assert obj.etag != created_etag
    assert obj.modified_at > created_at
    stored = type(obj).objects.get(pk=obj.pk)
    assert (stored.etag, stored.modified_at) == (obj.etag, obj.modified_at)

    # Also when saving only some fields.
    before = obj.etag
    obj.rbac_context = "C"
    obj.save(update_fields=["rbac_context"])
    stored = type(obj).objects.get(pk=obj.pk)
    assert stored.etag == obj.etag != before
    assert stored.modified_at == obj.modified_at


@pytest.mark.django_db
def test_rows_are_ordered_by_pk(django_user_model):
    assert Role._meta.ordering == ["pk"]
    assert RoleAssignment._meta.ordering == ["pk"]
