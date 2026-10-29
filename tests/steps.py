import logging

from rest_framework.reverse import reverse
from safetydance import step
from safetydance_django.test import Given, Http, Then, When

from scoped_rbac.models import Role
from tests.helpers import user_link
from tests.rest import ExampleMultipleContextsModelViewSet


@step
def role(role_json):
    if role_json is None:
        return None
    When.http.post(
        reverse("role-list"),
        role_json,
        format="json",
    )
    logging.info(Http.response)
    logging.info(Http.response.data)
    Then.http.status_code_is(201)
    return Http.response["location"]


@step
def create_editor_role(context_url):
    return role(
        {
            "definition": {
                "http.POST": [Role.resource_type.iri],
                "http.GET": [Role.resource_type.iri, Role.resource_type.list_iri],
                "http.PUT": [Role.resource_type.iri],
                "http.DELETE": [Role.resource_type.iri],
            },
            # TODO add these fields
            # "name": role_name,
            # "description": role_description,
            "rbac_context": context_url,
        }
    )


@step
def multiple_contexts_editor_role():
    return role(
        {
            "definition": {
                "http.POST": ExampleMultipleContextsModelViewSet.type_iri,
                "http.GET": [
                    ExampleMultipleContextsModelViewSet.type_iri,
                    f"{ExampleMultipleContextsModelViewSet.type_iri}/list",
                ],
                "http.PUT": ExampleMultipleContextsModelViewSet.type_iri,
                "http.DELETE": ExampleMultipleContextsModelViewSet.type_iri,
            },
            "rbac_context": "",
        }
    )


@step
def multiple_contexts_reader_role():
    return role(
        {
            "definition": {
                "http.GET": [
                    ExampleMultipleContextsModelViewSet.type_iri,
                    f"{ExampleMultipleContextsModelViewSet.type_iri}/list",
                ],
            },
            "rbac_context": "",
        }
    )


@step
def get_role_list():
    When.http.get(reverse("role-list"))
    Then.http.status_code_is(200)


@step
def role_list_contains(*role_urls):
    list_json = Http.response.json()
    urls = [x["href"] for x in list_json["content"]]
    for role_url in role_urls:
        assert role_url in urls, f"No matching role for {role_url} in {urls}"


@step
def role_list_does_not_contain(*role_urls):
    list_json = Http.response.json()
    urls = [x["href"] for x in list_json["content"]]
    for role_url in role_urls:
        assert role_url not in urls, f"Found a matching role for {role_url} in {urls}"


@step
def assign_role(role_url, user, context_url):
    When.http.post(
        reverse("roleassignment-list"),
        {
            "user": user_link(user.instance),
            "role": role_url,
            "rbac_context": context_url,
        },
        format="json",
    )
    Then.http.status_code_is(201)


@step
def get_user_rbac_policy():
    When.http.get(reverse("user-rbac-policy"), format="json")


@step
def put_safe(*args, **kwargs):
    if Http.response.has_header("etag"):
        kwargs["HTTP_IF_MATCH"] = Http.response["etag"]
    if Http.response.has_header("last-modified"):
        kwargs["HTTP_IF_UNMODIFIED_SINCE"] = Http.response["last-modified"]
    Http.response = Http.api_client.put(*args, **kwargs)


@step
def delete_safe(*args, **kwargs):
    if Http.response.has_header("etag"):
        kwargs["HTTP_IF_MATCH"] = Http.response["etag"]
    if Http.response.has_header("last-modified"):
        kwargs["HTTP_IF_UNMODIFIED_SINCE"] = Http.response["last-modified"]
    Http.response = Http.api_client.delete(*args, **kwargs)
