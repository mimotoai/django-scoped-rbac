import json

import pytest
from rest_framework.reverse import reverse
from safetydance_django.test import And, Given, Then, When, test_context

from .fixtures import create_user
from .steps import multiple_contexts_editor_role, multiple_contexts_reader_role


@pytest.mark.parametrize(
    "rbac_context, create_role, status_code",
    [
        ("context_1", multiple_contexts_editor_role, 201),
        ("context_2", multiple_contexts_editor_role, 201),
        ("context_1", multiple_contexts_reader_role, 403),
        ("context_2", multiple_contexts_reader_role, 403),
        ("context_1", None, 403),
        ("context_2", None, 403),
    ],
)
@pytest.mark.django_db
@test_context
def test_create(django_user_model, superuser, rbac_context, create_role, status_code):
    user = create_user(django_user_model)
    Given.http.force_authenticate(superuser.instance)
    if create_role is not None:
        role_url = create_role()
        And.assign_role(role_url, user, rbac_context)
    And.http.force_authenticate(user.instance)
    When.http.post(
        reverse("examplewithmultiplecontexts-list"),
        {"context_1": "context_1", "context_2": "context_2"},
        format="json",
    )
    Then.http.status_code_is(status_code)


@pytest.mark.parametrize("body", ["x", 5, None, True])
@pytest.mark.django_db
def test_a_scalar_body_reaches_contexts_from_as_an_empty_object(user, body):
    # The serializer's contexts_from reads a mapping: a JSON string, number or
    # null body is {} to it (as in ninja), so the request is checked, not a 500.
    from rest_framework.test import APIClient

    from .helpers import MULTI, grant

    grant(user, {"http.POST": [MULTI]}, "A")
    client = APIClient()
    client.force_authenticate(user)

    response = client.post(
        "/api/example-with-multiple-contexts/",
        json.dumps(body),
        content_type="application/json",
    )

    assert response.status_code in (400, 403), response.content
