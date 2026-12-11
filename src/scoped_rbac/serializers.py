try:
    import rest_framework  # noqa: F401
except ImportError as exc:
    raise ImportError(
        "scoped_rbac.serializers needs Django REST framework: "
        "pip install 'django-scoped-rbac[drf]'"
    ) from exc

from django.contrib.auth import get_user_model
from django.urls import NoReverseMatch
from rest_framework import serializers
from rest_framework.relations import PKOnlyObject
from rest_framework.reverse import reverse
from rest_framework.settings import api_settings
from rest_framework.utils.urls import remove_query_param

from . import iris
from .models import (
    INVALID_DEFINITION_MESSAGE,
    Role,
    RoleAssignment,
    is_valid_definition,
)

#: The code of the validation errors scoped-rbac raises itself, whose message the
#: problem-details rendering keeps (their problem code is ``invalid``).
SCOPED_RBAC_INVALID = "scoped_rbac_invalid"


def _is_role_viewset_detail(match):
    """Whether `match` is the ``retrieve`` route of a ``RoleViewSet`` (or a
    subclass): scoped-rbac's DRF role detail view, not another app's viewset
    registered as ``"roles"``."""
    from .rest import RoleViewSet

    cls = getattr(match.func, "cls", None)
    actions = getattr(match.func, "actions", None) or {}
    return (
        isinstance(cls, type)
        and issubclass(cls, RoleViewSet)
        and actions.get("get") == "retrieve"
    )


iris.register_role_detail_route("role-detail", _is_role_viewset_detail)


def resource_reverse(viewname, *, request=None, **kwargs):
    """
    DRF's ``reverse`` (versioning namespaces included), without the
    ``?format=`` override DRF copies from the request into every URL it
    reverses: a resource's IRI does not depend on how it was asked for, as in
    the ninja front end (the views render JSON whatever the request asks for,
    see :class:`scoped_rbac.rest.JSONOnlyNegotiation`).
    """
    url = reverse(viewname, request=request, **kwargs)
    override = api_settings.URL_FORMAT_OVERRIDE
    # A reversed path has no query string of its own.
    return remove_query_param(url, override) if override and "?" in url else url


def _role_iri(request, pk):
    """The DRF detail URL of Role `pk`, for a DRF request (else ``None``)."""
    if not hasattr(request, "versioning_scheme"):
        return None
    try:
        return resource_reverse("role-detail", args=[pk], request=request)
    except NoReverseMatch:
        return None


def register_role_iri_builder() -> None:
    """Have :func:`scoped_rbac.iris.role_iri` ask the DRF builder (idempotent).
    The app config calls it when the app is ready; importing this module does too."""
    iris.register_role_iri_builder(_role_iri)


register_role_iri_builder()


def _detail_iri(view_name, obj, request):
    """The absolute detail URL of `obj` on this front end."""
    return resource_reverse(view_name, args=[obj.pk], request=request)


class DetailIRIField(serializers.Field):
    """The read-only ``url``: the object's absolute detail URL."""

    def __init__(self, view_name, **kwargs):
        self.view_name = view_name
        kwargs["read_only"] = True
        kwargs["source"] = "*"
        super().__init__(**kwargs)

    def to_representation(self, value):
        return _detail_iri(self.view_name, value, self.context.get("request"))


class IRIReferenceField(serializers.Field):
    """
    A reference written as an IRI string. One that names nothing fails with this
    field's ``not_found_message`` and the code ``scoped_rbac_invalid``; a value
    that is not a string fails like a DRF ``CharField`` (code ``invalid``).
    """

    default_error_messages = {"invalid": "Not a valid string."}
    not_found_message = None

    def to_internal_value(self, data):
        if not isinstance(data, str):
            self.fail("invalid")
        found = self.from_iri(self.context.get("request"), data)
        if found is None:
            raise serializers.ValidationError(
                self.not_found_message, code=SCOPED_RBAC_INVALID
            )
        return found


class RoleIRIField(IRIReferenceField):
    """A Role, as its absolute detail URL (see :func:`iris.role_from_iri`)."""

    not_found_message = "Not a role of this API."

    def get_attribute(self, instance):
        # The IRI needs only the primary key: don't load the Role.
        return PKOnlyObject(pk=getattr(instance, f"{self.source}_id"))

    def from_iri(self, request, iri):
        return iris.role_from_iri(request, iri)

    def to_representation(self, value):
        return _detail_iri("role-detail", value, self.context.get("request"))


class UserIRIField(IRIReferenceField):
    """A user, as the IRI of the ``USER_IRI`` / ``USER_FROM_IRI`` settings."""

    not_found_message = "Not a user of this API."

    def from_iri(self, request, iri):
        return iris.user_from_iri(request, iri)

    def to_representation(self, value):
        return iris.user_iri(self.context.get("request"), value)


class RoleSerializer(serializers.ModelSerializer):
    """``{"url", "rbac_context", "definition"}``; writes omit ``url``. The
    ``definition`` is a JSON object, as the shipped ``rbac.Role`` schema says, and
    a policy (else ``"Not a valid policy definition."``, code ``invalid``)."""

    url = DetailIRIField("role-detail")

    class Meta:
        model = Role
        fields = ["url", "rbac_context", "definition"]

    def validate_definition(self, value):
        if not isinstance(value, dict):
            raise serializers.ValidationError("Not a JSON object.", code="invalid")
        if not is_valid_definition(value):
            raise serializers.ValidationError(
                INVALID_DEFINITION_MESSAGE, code=SCOPED_RBAC_INVALID
            )
        return value


class RoleAssignmentSerializer(serializers.ModelSerializer):
    """``{"url", "rbac_context", "user", "role"}``, with ``user`` and ``role`` as
    IRIs; writes omit ``url``."""

    url = DetailIRIField("roleassignment-detail")
    user = UserIRIField()
    role = RoleIRIField()

    class Meta:
        model = RoleAssignment
        fields = ["url", "rbac_context", "user", "role"]


class UserSerializer(serializers.HyperlinkedModelSerializer):
    """User Serialization"""

    class Meta:
        model = get_user_model()
        fields = (
            "url",
            "username",
            "email",
            "first_name",
            "last_name",
            "id",
        )
