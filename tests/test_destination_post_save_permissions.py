"""After an update, only the RBAC permissions are checked against the saved object."""

import pytest
from rest_framework.permissions import BasePermission, IsAuthenticated
from rest_framework.response import Response
from rest_framework.test import APIRequestFactory, force_authenticate
from rest_framework.views import APIView

from scoped_rbac import access
from scoped_rbac.models import RoleAssignment
from scoped_rbac.permissions import IsAuthorized
from scoped_rbac.rest import AccessControlledAPIView, RoleAssignmentViewSet

from .helpers import (
    BOTH_CONTEXTS,
    EXAMPLE,
    RA,
    AllowAll,
    BothContextsViewSet,
    DenyAll,
    NamedModelViewSet,
    assert_permission_denied,
    call_view,
    grant,
    make_role,
    role_link,
    scrudful_preconditions,
    user_link,
    with_permissions,
)
from .models import ExampleAccessControlledModel, ExampleBothContextsModel
from .serializers import ExampleBothContextsModelSerializer, ExampleNamedModelSerializer


class NotLocked(BasePermission):
    """An application object permission: locked objects cannot be edited."""

    def has_object_permission(self, request, view, obj):
        return obj.name != "locked"


@pytest.mark.django_db
def test_app_object_permissions_are_not_rechecked_after_the_save(user):
    grant(user, {"http.PATCH": [EXAMPLE]}, "A")
    target = ExampleAccessControlledModel.objects.create(name="draft", rbac_context="A")
    viewset = with_permissions(NamedModelViewSet, IsAuthorized, NotLocked)

    response = call_view(viewset, user, "patch", {"name": "locked"}, pk=target.pk)

    assert response.status_code == 200, response.content
    target.refresh_from_db()
    assert target.name == "locked"


@pytest.mark.parametrize(
    "permissions",
    [[IsAuthenticated & IsAuthorized], [DenyAll | IsAuthorized]],
    ids=["and", "or"],
)
@pytest.mark.django_db
def test_composed_rbac_permission_still_checks_the_destination(
    user, ra_patcher_in_a, permissions
):
    viewset = with_permissions(RoleAssignmentViewSet, *permissions)

    response = call_view(
        viewset,
        user,
        "patch",
        {"rbac_context": "V"},
        pk=ra_patcher_in_a.pk,
        headers=scrudful_preconditions(ra_patcher_in_a),
    )

    assert_permission_denied(response)
    ra_patcher_in_a.refresh_from_db()
    assert ra_patcher_in_a.rbac_context == "A"


@pytest.mark.django_db
def test_destination_requires_rbac_even_when_another_permission_allows(
    user, ra_patcher_in_a
):
    # AllowAll | IsAuthorized: DRF's OR short-circuits at AllowAll before and
    # after the save, so policy_for is first called by the post-save RBAC check.
    # It must still see the grants from before the update (PATCH in A only), not
    # those of the moved assignment itself (PATCH in V).
    viewset = with_permissions(RoleAssignmentViewSet, AllowAll | IsAuthorized)

    response = call_view(
        viewset,
        user,
        "patch",
        {"rbac_context": "V"},
        pk=ra_patcher_in_a.pk,
        headers=scrudful_preconditions(ra_patcher_in_a),
    )

    assert_permission_denied(response)
    assert RoleAssignment.objects.get(pk=ra_patcher_in_a.pk).rbac_context == "A"


class NoPostSaveChecksViewSet(RoleAssignmentViewSet):
    def get_post_save_permissions(self):
        return []


@pytest.mark.django_db
def test_overriding_post_save_permissions_to_none_skips_the_check(
    user, ra_patcher_in_a
):
    response = call_view(
        NoPostSaveChecksViewSet,
        user,
        "patch",
        {"rbac_context": "V"},
        pk=ra_patcher_in_a.pk,
        headers=scrudful_preconditions(ra_patcher_in_a),
    )

    assert response.status_code == 200, response.content
    ra_patcher_in_a.refresh_from_db()
    assert ra_patcher_in_a.rbac_context == "V"


# A model with an rbac_context column and rbac_contexts: RbacFilter lists objects
# by the column, so moving the column needs permission in its new value too.


@pytest.mark.django_db
def test_moving_rbac_context_column_to_unauthorized_context_is_forbidden(user):
    grant(user, {"http.PATCH": [BOTH_CONTEXTS]}, "A")
    target = ExampleBothContextsModel.objects.create(ctx_a="A", rbac_context="A")

    response = call_view(
        BothContextsViewSet, user, "patch", {"rbac_context": "Z"}, pk=target.pk
    )

    assert_permission_denied(response)
    target.refresh_from_db()
    assert (target.ctx_a, target.rbac_context) == ("A", "A")


@pytest.mark.django_db
def test_moving_rbac_context_column_to_granted_context_is_allowed(user):
    grant(user, {"http.PATCH": [BOTH_CONTEXTS]}, "A", "Z")
    target = ExampleBothContextsModel.objects.create(ctx_a="A", rbac_context="A")

    response = call_view(
        BothContextsViewSet, user, "patch", {"rbac_context": "Z"}, pk=target.pk
    )

    assert response.status_code == 200, response.content
    target.refresh_from_db()
    assert target.rbac_context == "Z"


@pytest.mark.parametrize(
    "granted, new_ctx_a, status",
    [(("A",), "Z", 403), (("A", "B"), "B", 200)],
    ids=["ungranted", "granted"],
)
@pytest.mark.django_db
def test_unchanged_rbac_context_column_follows_rbac_contexts(
    user, granted, new_ctx_a, status
):
    # rbac_context "C" is ungranted but unchanged, so only ctx_a decides.
    grant(user, {"http.PATCH": [BOTH_CONTEXTS]}, *granted)
    target = ExampleBothContextsModel.objects.create(ctx_a="A", rbac_context="C")

    response = call_view(
        BothContextsViewSet, user, "patch", {"ctx_a": new_ctx_a}, pk=target.pk
    )

    assert response.status_code == status, response.content
    target.refresh_from_db()
    assert target.ctx_a == (new_ctx_a if status == 200 else "A")
    assert target.rbac_context == "C"


@pytest.mark.django_db
def test_a_create_does_not_grant_its_own_post_save_check(user):
    # AllowAll | IsAuthorized short-circuits before the save: the post-save
    # check must still use the policy from before the create, not one built
    # after it that includes the assignment it just made (a self-grant).
    granting = make_role({"http.POST": [RA], "http.GET": [RA]})
    viewset = with_permissions(RoleAssignmentViewSet, AllowAll | IsAuthorized)

    response = call_view(
        viewset,
        user,
        "post",
        {"user": user_link(user), "role": role_link(granting), "rbac_context": "B"},
    )

    assert_permission_denied(response)
    assert not RoleAssignment.objects.filter(user=user).exists()


class AnyOneContextSerializer(ExampleBothContextsModelSerializer):
    """A multi-context body: any one of its contexts passes the request check."""

    contexts_from = staticmethod(
        access.contexts_of_each(
            lambda item: (
                [item[k] for k in ("rbac_context", "ctx_a") if k in item] or None
            )
        )
    )


class AnyOneContextViewSet(BothContextsViewSet):
    serializer_class = AnyOneContextSerializer


@pytest.mark.parametrize(
    "granted, status", [(["A"], 403), (["A", "C"], 201), (["C"], 403)]
)
@pytest.mark.django_db
def test_a_create_needs_its_rbac_context_like_an_update(user, granted, status):
    # Created in rbac_context C (the column RbacFilter lists by) with ctx_a A:
    # as for an update moving the column, C must allow the create, besides any
    # one of the object's contexts (A).
    grant(user, {"http.POST": [BOTH_CONTEXTS]}, *granted)

    response = call_view(
        AnyOneContextViewSet, user, "post", {"rbac_context": "C", "ctx_a": "A"}
    )

    assert response.status_code == status, response.content
    assert ExampleBothContextsModel.objects.exists() is (status == 201)


class WrappedIsAuthorized(IsAuthorized):
    """Wraps the default contexts_from: must behave exactly as the default."""

    def contexts_from(self, view, content):
        return super().contexts_from(view, content)


@pytest.mark.parametrize("permission", [IsAuthorized, WrappedIsAuthorized])
@pytest.mark.django_db
def test_a_wrapped_default_contexts_from_keeps_a_puts_context(user, permission):
    # A PUT that writes no rbac_context keeps the object's (A, granted), with
    # the default contexts_from or one that wraps it.
    grant(user, {"http.PUT": [EXAMPLE], "http.GET": [EXAMPLE]}, "A")
    target = ExampleAccessControlledModel.objects.create(name="a", rbac_context="A")
    viewset = with_permissions(NamedModelViewSet, permission)

    response = call_view(viewset, user, "put", {"name": "b"}, pk=target.pk)

    assert response.status_code == 200, response.content
    target.refresh_from_db()
    assert (target.rbac_context, target.name) == ("A", "b")


class RaisingContextsSerializer(ExampleNamedModelSerializer):
    """An adopter contexts_from that assumes an object body."""

    @classmethod
    def contexts_from(cls, body):
        return [body.get("rbac_context", "")]


class RaisingContextsViewSet(NamedModelViewSet):
    serializer_class = RaisingContextsSerializer


@pytest.mark.parametrize("body", [[1], [{"rbac_context": "A"}]])
@pytest.mark.django_db
def test_a_contexts_from_raising_on_a_body_shape_refuses_it(user, body):
    # body.get on a list: refused (403), as on ninja, not a 500.
    grant(user, {"http.POST": [EXAMPLE]}, "A", "")

    response = call_view(RaisingContextsViewSet, user, "post", body)

    assert_permission_denied(response)
    assert not ExampleAccessControlledModel.objects.exists()


@pytest.mark.django_db
def test_a_drf_update_reads_its_row_as_few_times_as_it_must(user):
    # get_object's lookup, the stored column before the save, and one read of
    # the saved row (through get_queryset()) for the response and the checks.
    from django.db import connection
    from django.test.utils import CaptureQueriesContext

    grant(user, {"http.PATCH": [EXAMPLE]}, "A")
    target = ExampleAccessControlledModel.objects.create(name="a", rbac_context="A")
    table = ExampleAccessControlledModel._meta.db_table

    with CaptureQueriesContext(connection) as captured:
        response = call_view(
            NamedModelViewSet, user, "patch", {"name": "b"}, pk=target.pk
        )

    assert response.status_code == 200, response.content
    selects = [
        q["sql"]
        for q in captured
        if q["sql"].lstrip().upper().startswith("SELECT") and table in q["sql"]
    ]
    assert len(selects) == 3, selects
    assert response.data["name"] == "b"


class UpsertView(AccessControlledAPIView, APIView):
    """A view of the adopter's own, without the viewset's post-save check."""

    permission_classes = [IsAuthorized]
    resource_type_iri = EXAMPLE

    def put(self, request):
        return Response({"ok": True})


@pytest.mark.django_db
def test_a_view_without_a_post_save_check_checks_a_put_in_the_default(user):
    # Only a view that re-checks after the save (AccessControlledModelViewSet)
    # keeps the object's context for a PUT writing none; any other view checks
    # it in "" (PUT only in B here: 403).
    grant(user, {"http.PUT": [EXAMPLE]}, "B")
    request = APIRequestFactory().put("/", {"name": "x"}, format="json")
    force_authenticate(request, user)

    response = UpsertView.as_view()(request).render()

    assert response.status_code == 403, response.content
    # In "" it is allowed (the default the PUT writes).
    grant(user, {"http.PUT": [EXAMPLE]}, "")
    request = APIRequestFactory().put("/", {"name": "x"}, format="json")
    force_authenticate(request, user)
    response = UpsertView.as_view()(request).render()
    assert response.status_code == 200, response.content
