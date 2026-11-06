import json
import threading
from collections import OrderedDict
from uuid import uuid4

from django.conf import settings
from django.db import models
from django.utils.timezone import now

from .conf import operators, scoped_rbac_settings
from .policy import Expression, Operator, as_node, policy_from_json
from .registry import ResourceType, register_access_controlled_model

#: The message of the validation error of a Role ``definition`` that is a JSON
#: object but not a policy (both front ends answer it the same).
INVALID_DEFINITION_MESSAGE = "Not a valid policy definition."


class InvalidDefinition(ValueError):
    """A Role definition that is policy JSON whose conditions cannot be
    evaluated."""


def _check(definition):
    """
    The policy node of `definition`, checked: :func:`policy_from_json` reads it
    (``TypeError`` or ``ValueError`` otherwise), every condition is valid (issue
    #17), every CEL expression compiles in the settings' environment (it is kept
    compiled, for evaluation; ``cel.InvalidExpression``, a ``ValueError``,
    otherwise) and every operator is registered (``InvalidDefinition``
    otherwise). Configuration errors (``ImproperlyConfigured``, ``ImportError``)
    propagate.
    """
    node = as_node(policy_from_json(definition))
    for condition in _conditions(node):
        if not condition.is_valid:
            raise InvalidDefinition(f"The condition {condition!r} is invalid")
        if isinstance(condition, Expression):
            condition.compiled_expression  # noqa: B018
        elif isinstance(condition, Operator):
            if condition.operator_name not in operators():
                raise InvalidDefinition(
                    f"The operator {condition.operator_name!r} is not registered"
                )
    return node


#: The most checked definitions kept (:func:`checked_policy`).
CHECKED_POLICIES_SIZE = 1024

_checked_policies: OrderedDict = OrderedDict()
_checked_policies_settings = None
_checked_policies_lock = threading.Lock()


def clear_checked_policies() -> None:
    """Forget every checked definition (done when the settings change)."""
    with _checked_policies_lock:
        _checked_policies.clear()


def checked_policies_size() -> int:
    return len(_checked_policies)


#: The types a cache key is made of: exactly these (not subclasses, such as
#: ``SafeString``, which the check rejects where it wants a ``str``).
_JSON_TYPES = (str, int, float, bool, type(None))
#: Deeper than this, a definition is not a policy (nor a key): checked, not kept.
_KEY_DEPTH = 80


def _cache_key(definition) -> str | None:
    """`definition`'s canonical JSON when it is made only of exactly JSON types
    (dicts with exactly-``str`` keys, lists, ``str``, ``int``, ``float``,
    ``bool``, ``None``), so that equal keys are equal definitions to the check;
    else (or nested too deeply) ``None``, and it is checked but not kept. Keys
    keep their order (the node's JSON is sorted anyway)."""
    stack = [(definition, 0)]
    while stack:
        value, depth = stack.pop()
        if depth > _KEY_DEPTH:
            return None
        kind = type(value)
        if kind is dict:
            for key, item in value.items():
                if type(key) is not str:
                    return None
                stack.append((item, depth + 1))
        elif kind is list:
            stack.extend((item, depth + 1) for item in value)
        elif kind not in _JSON_TYPES:
            return None
    return json.dumps(definition, ensure_ascii=False)


def _check_reason(definition):
    """``(node, None)``, or ``(None, reason)`` with the reason as text (a cached
    rejection keeps no exception, and so no traceback)."""
    try:
        return _check(definition), None
    except (TypeError, ValueError) as error:
        return None, f"{type(error).__name__}: {error}"


def _checked(definition):
    """``(node, None)`` or ``(None, reason)`` for `definition`, from the cache when
    it was checked under the current settings."""
    global _checked_policies_settings
    current = scoped_rbac_settings()
    # Resolved outside the check: a broken CEL_FUNCTIONS or OPERATORS setting is
    # ImproperlyConfigured, not a definition rejected (or a role skipped).
    current.cel_environment  # noqa: B018
    operators()
    key = _cache_key(definition)
    if key is None:
        return _check_reason(definition)
    with _checked_policies_lock:
        if _checked_policies_settings is not current:
            _checked_policies.clear()
            _checked_policies_settings = current
        found = _checked_policies.get(key)
        if found is not None:
            _checked_policies.move_to_end(key)
            return found
    found = _check_reason(definition)
    with _checked_policies_lock:
        if _checked_policies_settings is current:
            _checked_policies[key] = found
            _checked_policies.move_to_end(key)
            while len(_checked_policies) > CHECKED_POLICIES_SIZE:
                _checked_policies.popitem(last=False)
    return found


def checked_policy(definition):
    """
    The policy of `definition` (a Role's), or ``None`` when it is not a policy
    whose conditions can be evaluated (see :func:`_check`): policy JSON that
    :func:`~scoped_rbac.policy.policy_from_json` cannot read, an invalid
    condition (issue #17), a CEL expression that does not compile in the
    settings' environment, or an operator that is not registered
    (:func:`scoped_rbac.conf.operators`). The one check of both front ends'
    writes, of the roles a user's policy is built from and of
    :attr:`Role.as_policy`.

    Checked once per content (its canonical JSON, see :func:`_cache_key`) and
    kept, at most
    :data:`CHECKED_POLICIES_SIZE` definitions, least recently used first out,
    until the settings change. The node is shared: policies are immutable. A
    configuration error (``ImproperlyConfigured``) propagates.
    """
    return _checked(definition)[0]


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
    conditional create locks (:func:`scoped_rbac.conditional.collection_locked`)
    while its preconditions are checked against the list's validators and the
    object is saved, so that two creates carrying the same ``If-Match`` can't
    both succeed (#62). ``holds`` counts the locks taken; nothing else reads it.
    """

    label = models.CharField(max_length=255, primary_key=True)
    holds = models.PositiveBigIntegerField(default=0)
