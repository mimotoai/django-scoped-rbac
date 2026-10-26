from uuid import uuid4

from django.conf import settings
from django.db import models
from django.utils.timezone import now

from .conf import operators
from .policy import Expression, Operator, as_node, policy_from_json
from .registry import ResourceType, register_access_controlled_model

#: The message of the validation error of a Role ``definition`` that is a JSON
#: object but not a policy (both front ends answer it the same).
INVALID_DEFINITION_MESSAGE = "Not a valid policy definition."


def checked_policy(definition):
    """
    The policy of `definition` (a Role's), or ``None`` when it is not a policy
    whose conditions can be evaluated: :func:`~scoped_rbac.policy.policy_from_json`
    cannot read it (it raises ``TypeError``, ``ValueError``, ``Exception`` and
    others), or one of its conditions is invalid (issue #17), a CEL expression
    that does not compile in the settings' environment, or an operator that is
    not registered (:func:`scoped_rbac.conf.operators`). The one check of both
    front ends' writes and of the roles a user's policy is built from.
    """
    try:
        node = as_node(policy_from_json(definition))
        for condition in _conditions(node):
            if not condition.is_valid:
                return None
            if isinstance(condition, Expression):
                # Compiled as evaluation compiles it, and kept for it.
                condition.compiled_expression  # noqa: B018
            elif isinstance(condition, Operator):
                if condition.operator_name not in operators():
                    return None
    except Exception:
        return None
    return node


def _conditions(node):
    """Every condition of `node` and of the nodes below it."""
    stack = [node]
    while stack:
        current = stack.pop()
        yield from current.conditions
        stack.extend(as_node(child) for child in current.children.values())


def is_valid_definition(definition) -> bool:
    """Whether `definition` is a policy whose conditions can be evaluated
    (:func:`checked_policy`)."""
    return checked_policy(definition) is not None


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
