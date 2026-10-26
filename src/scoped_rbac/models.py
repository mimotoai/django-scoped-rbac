from uuid import uuid4

from django.conf import settings
from django.db import models
from django.utils.timezone import now

from .policy import policy_from_json
from .registry import ResourceType, register_access_controlled_model

#: The message of the validation error of a Role ``definition`` that is a JSON
#: object but not a policy (both front ends answer it the same).
INVALID_DEFINITION_MESSAGE = "Not a valid policy definition."


def is_valid_definition(definition) -> bool:
    """Whether `definition` is a policy :func:`~scoped_rbac.policy.policy_from_json`
    reads without an error (it raises ``TypeError``, ``ValueError``, ``Exception``
    and others for content that is not a policy). Conditions are read, not
    compiled: an invalid condition is kept, and fails when evaluated."""
    try:
        policy_from_json(definition)
    except Exception:
        return False
    return True


class IdentifiedByIRI:
    """
    A model mixin that has an associated RDF IRI indicating its RDF type.

    Subclasses **MUST** define a `resource_type: ResourceType` property.
    """

    ...


class AccessControlledModel(IdentifiedByIRI, models.Model):
    """
    Model classes that will be access controlled in a `rest_framework` view **MUST**
    subclass this class.

    Subclasses **MUST** define a `resource_type: ResourceType` property.
    """

    rbac_context = models.CharField(max_length=2048, default="", blank=True)

    class Meta:
        abstract = True

    @classmethod
    def __init_subclass__(cls, **kwargs):
        super().__init_subclass__(**kwargs)
        register_access_controlled_model(cls)


def _renew_validators(instance, kwargs):
    """
    Give `instance` a new ``etag`` (``uuid4().hex``) and ``modified_at`` (now)
    before a ``save(**kwargs)``, adding both to any ``update_fields``, so each
    front end serves fresh validators without serializer fields. An empty
    ``update_fields`` (a save that writes nothing) is left alone.
    """
    update_fields = kwargs.get("update_fields")
    if update_fields is not None:
        update_fields = set(update_fields)
        if not update_fields:
            return
        kwargs["update_fields"] = update_fields | {"etag", "modified_at"}
    instance.etag = uuid4().hex
    instance.modified_at = now()


def model_etag(obj):
    """The default ETag validator of both front ends: the object's ``etag``."""
    return obj.etag


def model_modified_at(obj):
    """The default Last-Modified validator of both front ends: the object's
    ``modified_at``."""
    return obj.modified_at


class Role(AccessControlledModel):
    definition = models.JSONField(null=False)
    modified_at = models.DateTimeField()
    etag = models.CharField(max_length=40)

    # Required by AccessControlled
    resource_type = ResourceType(
        "rbac.Role", "Role", "A Role definition as a JSON resource."
    )

    class Meta:
        ordering = ["pk"]

    def save(self, *args, **kwargs):
        _renew_validators(self, kwargs)
        super().save(*args, **kwargs)

    @property
    def as_policy(self):
        return policy_from_json(self.definition)

    def to_cel(self):
        """The fields a CEL condition on a Role can read: ``rbac_context`` and
        ``definition``."""
        return {"rbac_context": self.rbac_context, "definition": self.definition}


class RoleAssignment(AccessControlledModel):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    role = models.ForeignKey(Role, on_delete=models.CASCADE)
    resource_type = ResourceType(
        "rbac.RoleAssignment",
        "RoleAssignment",
        "The assignment of an rbac.Role to a User.",
    )
    modified_at = models.DateTimeField()
    etag = models.CharField(max_length=40)

    class Meta:
        ordering = ["pk"]

    def save(self, *args, **kwargs):
        _renew_validators(self, kwargs)
        super().save(*args, **kwargs)

    def to_cel(self):
        """The fields a CEL condition on a RoleAssignment can read:
        ``rbac_context``, ``user_id`` and ``role_id``."""
        return {
            "rbac_context": self.rbac_context,
            "user_id": self.user_id,
            "role_id": self.role_id,
        }


# TODO Figure out how to support custom User models
UserResourceType = ResourceType("rbac.User", "User", "A resource representing a User.")
