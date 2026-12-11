"""The reasons of a refusal and the errors the checks raise, framework-neutral:
front ends answer each as their own error response."""

from collections.abc import Callable, Sequence

from .contexts import _ANY_CONTEXT, RESERVED_CONTEXT_PREFIX
from .rbac_contexts import SOME_CONTEXT

#: A refusal's reasons: the messages themselves, or a function of no
#: arguments computing them, called only when they are read.
Reasons = Sequence[str] | Callable[[], Sequence[str]]


def _deferred(reasons: Reasons) -> tuple[str, ...] | Callable[[], Sequence[str]]:
    """`reasons` as held until read: a function as it is, messages as a
    tuple."""
    return reasons if callable(reasons) else tuple(reasons)


def _resolved(reasons) -> tuple[str, ...]:
    """The messages of `reasons` as `_deferred` holds them."""
    return tuple(reasons()) if callable(reasons) else reasons


class AccessError(Exception):
    code: str = "permission_denied"
    default_message: str = "You do not have permission to perform this action."

    def __init__(self, message: str | None = None, *, reasons: Reasons = ()):
        self.message = message if message is not None else self.default_message
        self._reasons = _deferred(reasons)
        super().__init__(self.message)

    @property
    def message(self) -> str:
        """What the front ends answer. A subclass whose ``__init__`` skips
        ours and sets none reads the class's `default_message`."""
        return self.__dict__.get("_message", self.default_message)

    @message.setter
    def message(self, value: str) -> None:
        self.__dict__["_message"] = value

    @property
    def reasons(self) -> tuple[str, ...]:
        """Why it was refused: see `AccessDenied`. Empty for any other
        error. Given as a function, they are computed when first read, then
        kept."""
        # A subclass whose __init__ skips ours has none.
        reasons = getattr(self, "_reasons", ())
        if callable(reasons):
            reasons = self._reasons = _resolved(reasons)
        return reasons


class AccessDenied(AccessError):
    """A refusal (403, or 401 for the anonymous user). One made on a policy
    decision carries its `reasons` (:func:`scoped_rbac.access.refusal_reasons`): the messages of
    the requester's conditions that did not allow it, empty when there are
    none.

    `reasons` may be given as a function of no arguments, as every refusal
    of a policy decision gives them: they are computed (each condition
    evaluated again, by :meth:`~scoped_rbac.policy.RootPolicy.explain`) only
    when read, as an error answer reads them. A refusal that something else
    overrules, so that the request is allowed (a DRF permission composed
    with ``|``, a method scrudful checks for an OPTIONS's ``Allow``), never
    computes them."""

    code = "permission_denied"
    default_message = "You do not have permission to perform this action."


class ObjectNotFound(AccessError):
    code = "not_found"
    default_message = "Not found."


class ReservedContext(AccessError):
    code = "reserved_rbac_context"
    default_message = (
        f"rbac contexts starting with {RESERVED_CONTEXT_PREFIX!r} (such as "
        f"{SOME_CONTEXT!r}) and the context {_ANY_CONTEXT!r} are reserved and "
        "cannot be assigned to an object."
    )


class InvalidContext(AccessError):
    """A body's list ``rbac_context`` holding an array or object: a context is a
    string, and an array or object in the list names none. A 400 naming the
    field, before any grant is evaluated."""

    code = "invalid"
    field = "rbac_context"
    default_message = "A context is a string, not an array or object."


class PrimaryKeyChanged(AccessError):
    code = "primary_key_changed"
    default_message = "The primary key cannot be changed by an update."


class ConditionalListTooLarge(AccessError):
    """A list that would be checked object by object (a conditional grant's
    candidates, or every object of a list filtered per object) on more objects
    than ``SCOPED_RBAC["CONDITIONAL_LIST_MAX_ROWS"]`` (a 400 in both front
    ends)."""

    code = "conditional_list_too_large"
    default_message = (
        "This list needs checking object by object on more objects than the "
        "configured limit; narrow it or ask for an unconditional grant."
    )
