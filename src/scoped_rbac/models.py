from uuid import uuid4

from django.conf import settings
from django.db import models
from django.utils.timezone import now

from .conf import operators, scoped_rbac_settings  # noqa: F401  # re-exported
from .definitions import (  # noqa: F401  # re-exported
    CHECKED_POLICIES_SIZE,
    INVALID_DEFINITION_MESSAGE,
    InvalidDefinition,
    _check,
    _check_reason,
    _checked,
    _checked_policies,
    _conditions,
    checked_policies_size,
    checked_policy,
    clear_checked_policies,
    is_valid_definition,
)
from .policy import (  # noqa: F401  # re-exported
    Expression,
    Operator,
    as_node,
    policy_from_json,
)
from .registry import ResourceType, register_access_controlled_model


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
        """The role's policy (:func:`checked_policy`). Raises ``ValueError``,
        naming the role, for a definition the check rejects: exactly those whose
        assignments a user's policy leaves out."""
        node, reason = _checked(self.definition)
        if node is None:
            raise ValueError(
                f"Role {self.pk} has a definition that is not a valid policy: {reason}"
            )
        return node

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
        """The fields a CEL condition on a RoleAssignment can read without a
        request: ``rbac_context``, ``user_id`` and ``role_id``."""
        return {
            "rbac_context": self.rbac_context,
            "user_id": self.user_id,
            "role_id": self.role_id,
        }

    def cel_resource(self, request):
        """What a condition reads for this RoleAssignment when a request checks
        it (:func:`scoped_rbac.access.cel_resource`): :meth:`to_cel`, plus
        ``user`` and ``role``, the IRIs the API's bodies carry (the
        ``USER_IRI`` setting's, and the role's detail URL on the front end
        serving `request`), so that a grant conditional on them ("may assign
        role X") holds alike for the request body and for the saved object.
        The IRIs are computed once per user and role in a request (a
        conditional list evaluates every row)."""
        from . import iris

        cache = _cel_iri_cache(request)
        user_key = ("user", self.user_id)
        if user_key not in cache:
            cache[user_key] = iris.user_iri(request, self.user)
        role_key = ("role", self.role_id)
        if role_key not in cache:
            cache[role_key] = iris.role_iri(request, self.role_id)
        fields = {**self.to_cel(), "user": cache[user_key]}
        if cache[role_key] is not None:
            fields["role"] = cache[role_key]
        return fields


_CEL_IRI_CACHE_ATTR = "_scoped_rbac_cel_iris"


def _cel_iri_cache(request) -> dict:
    """The cache of the IRIs conditions read (see
    ``RoleAssignment.cel_resource``) on `request` itself (a DRF ``Request``
    and its ``HttpRequest`` may build different role IRIs)."""
    cache = request.__dict__.get(_CEL_IRI_CACHE_ATTR)
    if cache is None:
        cache = request.__dict__[_CEL_IRI_CACHE_ATTR] = {}
    return cache


# TODO Figure out how to support custom User models
UserResourceType = ResourceType("rbac.User", "User", "A resource representing a User.")


class CollectionLock(models.Model):
    """
    One row per model (``label``: its ``_meta.label_lower``), which a
    conditional create locks (:func:`scoped_rbac.conditional.lock_collection`)
    while its preconditions are checked against the list's validators and the
    object is saved, so that two creates carrying the same ``If-Match`` can't
    both succeed (#62). ``holds`` counts the locks taken; nothing else reads it.
    """

    label = models.CharField(max_length=255, primary_key=True)
    holds = models.PositiveBigIntegerField(default=0)
