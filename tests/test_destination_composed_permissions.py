"""Update checks with DRF's composed permissions (&, |, ~)."""

import pytest
from rest_framework.permissions import IsAuthenticated

from scoped_rbac.permissions import IsAuthorized
from scoped_rbac.rbac_contexts import SOME_CONTEXT
from scoped_rbac.rest import RoleAssignmentViewSet

from .helpers import (
    PROJECT,
    DenyAll,
    ProjectIsAuthorized,
    ProjectViewSet,
    assert_permission_denied,
    assert_reserved_context_rejected,
    call_view,
    derived,
    grant,
    scrudful_preconditions,
    with_permissions,
)
from .models import (
    ExampleDerivedContextModel,
    ExampleFolder,
    ExampleProjectModel,
)


class ComposedPermissionRoleAssignmentViewSet(RoleAssignmentViewSet):
    permission_classes = [IsAuthenticated & IsAuthorized]


@pytest.mark.django_db
def test_patch_through_composed_permission_classes_checks_saved_context(
    user, ra_patcher_in_a
):
    response = call_view(
        ComposedPermissionRoleAssignmentViewSet,
        user,
        "patch",
        {"rbac_context": "V"},
        pk=ra_patcher_in_a.pk,
        headers=scrudful_preconditions(ra_patcher_in_a),
    )

    assert_permission_denied(response)
    ra_patcher_in_a.refresh_from_db()
    assert ra_patcher_in_a.rbac_context == "A"


PROJECT_PERMISSIONS = {
    "plain": [ProjectIsAuthorized],
    "and": [ProjectIsAuthorized & IsAuthenticated],
    "not-not": [~~ProjectIsAuthorized],
    "or": [ProjectIsAuthorized | DenyAll],
    "and-right": [IsAuthenticated & ProjectIsAuthorized],
    "or-right": [DenyAll | ProjectIsAuthorized],
}


@pytest.fixture(params=sorted(PROJECT_PERMISSIONS))
def project_view(request):
    viewset = with_permissions(ProjectViewSet, *PROJECT_PERMISSIONS[request.param])

    def call(user, method, data, pk=None):
        return call_view(viewset, user, method, data, pk=pk)

    return call


@pytest.mark.django_db
def test_patch_into_reserved_context_via_composed_permission_is_rejected(
    user, project_view
):
    grant(user, {"http.PATCH": [PROJECT]}, "A")
    target = ExampleProjectModel.objects.create(project="A")

    response = project_view(user, "patch", {"project": SOME_CONTEXT}, pk=target.pk)

    assert_reserved_context_rejected(response)
    target.refresh_from_db()
    assert target.project == "A"


@pytest.mark.django_db
def test_post_into_reserved_context_via_composed_permission_is_rejected(
    user, project_view
):
    grant(user, {"http.POST": [PROJECT]}, "A")

    response = project_view(user, "post", {"project": SOME_CONTEXT})

    assert_reserved_context_rejected(response)
    assert not ExampleProjectModel.objects.exists()


@pytest.mark.django_db
def test_patch_and_post_into_granted_context_via_composed_permission_are_allowed(
    user, project_view
):
    grant(user, {"http.PATCH": [PROJECT], "http.POST": [PROJECT]}, "A", "B")
    target = ExampleProjectModel.objects.create(project="A")

    patched = project_view(user, "patch", {"project": "B"}, pk=target.pk)
    created = project_view(user, "post", {"project": "A"})

    assert patched.status_code == 200, patched.content
    assert created.status_code == 201, created.content
    target.refresh_from_db()
    assert target.project == "B"
    assert ExampleProjectModel.objects.filter(project="A").count() == 1


# AND-ed IsAuthorized leaves with different contexts_for: a list keeps only the
# objects every one of them allows, as the detail requires (DRF only).


def _composed(*permission_classes):
    from rest_framework import serializers

    from .folder_example import FolderDocViewSet

    class Serializer(serializers.ModelSerializer):
        class Meta:
            model = ExampleDerivedContextModel
            fields = ["id", "name"]

    return type(
        "Composed",
        (FolderDocViewSet,),
        {
            "serializer_class": Serializer,
            "permission_classes": list(permission_classes),
        },
    )


def _get(viewset, user, pk=None):
    from rest_framework.test import APIRequestFactory, force_authenticate

    request = APIRequestFactory().get("/")
    force_authenticate(request, user=user)
    action = "list" if pk is None else "retrieve"
    kwargs = {} if pk is None else {"pk": str(pk)}
    return viewset.as_view({"get": action})(request, **kwargs).render()


@pytest.mark.parametrize("folder_first", [False, True])
@pytest.mark.parametrize(
    "granted, listed, detail",
    # Granted in "A" only, neither is allowed by both: hidden (404), as missing.
    [(["A"], set(), 404), (["A", "B"], {"x", "y"}, 200)],
)
@pytest.mark.django_db
def test_and_ed_rbac_permissions_list_what_they_all_allow(
    user, folder_first, granted, listed, detail
):
    from .folder_example import IRI, FolderIsAuthorized

    leaves = [IsAuthorized, FolderIsAuthorized]
    viewset = _composed(*(reversed(leaves) if folder_first else leaves))
    grant(user, {"http.GET": [IRI, f"{IRI}/list"]}, *granted)
    # x: column "A", folder moved to "B"; y: column "B", folder moved to "A".
    x, y = derived("x", "A"), derived("y", "B")
    ExampleFolder.objects.filter(pk=x.folder_id).update(ctx="B")
    ExampleFolder.objects.filter(pk=y.folder_id).update(ctx="A")

    response = _get(viewset, user)

    assert response.status_code == 200, response.content
    assert {e["content"]["name"] for e in response.data["content"]} == listed
    for obj in (x, y):
        assert _get(viewset, user, obj.pk).status_code == detail


@pytest.mark.parametrize("folder_first", [False, True])
@pytest.mark.django_db
def test_or_ed_rbac_permissions_list_what_any_allows(user, folder_first):
    # IsAuthorized | FolderIsAuthorized: the detail passes if either does, so
    # the list keeps an object either allows, and the lookup is not narrowed
    # by the column.
    from .folder_example import IRI, FolderIsAuthorized

    permission = (
        (FolderIsAuthorized | IsAuthorized)
        if folder_first
        else (IsAuthorized | FolderIsAuthorized)
    )
    viewset = _composed(permission)
    grant(user, {"http.GET": [IRI, f"{IRI}/list"]}, "A")
    x, y = derived("x", "A"), derived("y", "B")
    ExampleFolder.objects.filter(pk=x.folder_id).update(ctx="B")
    ExampleFolder.objects.filter(pk=y.folder_id).update(ctx="A")
    z = derived("z", "C")  # allowed by neither

    response = _get(viewset, user)

    assert response.status_code == 200, response.content
    assert {e["content"]["name"] for e in response.data["content"]} == {"x", "y"}
    assert _get(viewset, user, x.pk).status_code == 200
    assert _get(viewset, user, y.pk).status_code == 200
    assert _get(viewset, user, z.pk).status_code == 404


class _DenyObjects(IsAuthenticated):
    """Never allows an object (a non-RBAC operand of ``|``)."""

    def has_object_permission(self, request, view, obj):
        return False


@pytest.mark.parametrize(
    "permissions, listed, x_detail",
    [
        # Required: IsAuthorized (column) and FolderIsAuthorized (folder); the
        # | with a non-RBAC permission adds no alternative to the folder's.
        ("mixed", set(), 404),
        # Under |, a non-RBAC operand grants nothing as far as the list (and
        # the detail lookup, filtered the same way) is concerned.
        ("folder-or-deny", {"x"}, 200),
    ],
)
@pytest.mark.django_db
def test_mixed_compositions_list_what_their_detail_shows(
    user, permissions, listed, x_detail
):
    from .folder_example import IRI, FolderIsAuthorized

    viewset = _composed(
        *(
            [IsAuthorized, FolderIsAuthorized | _DenyObjects]
            if permissions == "mixed"
            else [FolderIsAuthorized | _DenyObjects]
        )
    )
    grant(user, {"http.GET": [IRI, f"{IRI}/list"]}, "A")
    # x: column "B", folder moved to "A"; y: column and folder "C".
    x, y = derived("x", "B"), derived("y", "C")
    ExampleFolder.objects.filter(pk=x.folder_id).update(ctx="A")

    response = _get(viewset, user)

    assert response.status_code == 200, response.content
    assert {e["content"]["name"] for e in response.data["content"]} == listed
    assert _get(viewset, user, x.pk).status_code == x_detail
    assert _get(viewset, user, y.pk).status_code == 404
