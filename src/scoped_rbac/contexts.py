"""Access-control contexts: how a context is named, which are reserved, and how
a value given as contexts is read as a list of them. Framework-neutral: a front
end registers the lazy types it wants read as one context
(:func:`register_lazy_types`)."""

import logging
import sys
import unicodedata
from collections.abc import Iterable, Sequence

from . import bodies, policy

# The name is kept from when this code lived in scoped_rbac.access: logging
# configuration and caplog filters name it.
logger = logging.getLogger("scoped_rbac.access")

RESERVED_CONTEXT_PREFIX = "__"
# The key that matches any context in a policy (scoped_rbac.policy.ANY).
_ANY_CONTEXT = policy.ANY

#: The types whose instances are read as one context, never iterated or
#: evaluated (a lazy string, a lazy object standing for a list). A front end
#: registers its own with :func:`register_lazy_types`.
LAZY_TYPES: tuple[type, ...] = ()


def register_lazy_types(*types: type) -> None:
    """Have an instance of any of `types` read by :func:`as_contexts` as one
    context, never iterated. Django's lazy types (``Promise``, ``LazyObject``)
    are registered when ``scoped_rbac.conf`` is imported (installing the app does
    that), and by :func:`as_contexts` itself whenever Django's
    ``django.utils.functional`` is loaded and they are not registered yet,
    whatever else is registered.
    Raises ``TypeError`` for an argument that is not a type."""
    global LAZY_TYPES
    for each in types:
        if not isinstance(each, type):
            raise TypeError(f"{each!r} is not a type")
    LAZY_TYPES = tuple(dict.fromkeys((*LAZY_TYPES, *types)))


def _register_loaded_django_lazy_types() -> None:
    """If Django's ``django.utils.functional`` is already loaded (a
    ``sys.modules`` lookup, never an import) and its lazy types are not all
    registered, register them, whatever else is registered: a lazy value read
    before ``scoped_rbac.conf`` registers them would be iterated (a lazy
    ``"__SOME_CONTEXT__"`` into one-character contexts)."""
    functional = sys.modules.get("django.utils.functional")
    if functional is None:
        return
    wanted = (functional.Promise, functional.LazyObject)
    if not all(each in LAZY_TYPES for each in wanted):
        register_lazy_types(*wanted)


def action_iri_for(method):
    if method == "HEAD":
        method = "GET"
    return f"http.{method}"


def object_contexts(obj):
    """
    Return the rbac contexts of `obj`: its `rbac_contexts` if it defines them (which
    may be empty, granting nothing; read by :func:`as_contexts`: a ``str`` is
    one context), else `[obj.rbac_context]`.
    """
    contexts = getattr(obj, "rbac_contexts", None)
    if contexts is None:
        return [obj.rbac_context]
    return as_contexts(contexts)


# Characters that render as nothing but are not in the removed categories.
_INVISIBLE_FILLERS = frozenset("\u115f\u1160\u3164\uffa0\u2800")
_INVISIBLE_CATEGORIES = frozenset({"Cf", "Cc", "Mn", "Me"})


class _Unnamed:
    """A context that is not a ``str`` (a lazy string, a ``UserString``, an
    object passing as a ``str``, ``bytes``, a number, a value of your own): it
    names no context of a policy, so only a grant in every context (``"*"``)
    reaches it. One per value, equal only to itself. Its ``value`` is the
    value given, never read."""

    __slots__ = ("value",)

    def __init__(self, value):
        self.value = value

    def __repr__(self):
        kind = type(self.value)
        return f"<not a context name: a {kind.__module__}.{kind.__qualname__}>"


def context_name(context):
    """
    `context` in the one shape the checks read, the name a policy is looked
    up by. A context name is a ``str`` and nothing else: a ``str`` is the
    exact ``str`` of its characters (a subclass, such as a ``StrEnum`` member,
    as its value; one hashing or comparing as another name as its own
    characters). Any other value names no context (`_Unnamed`), which only a
    grant in every context (``"*"``) reaches: a lazy string
    (``gettext_lazy``, ``lazystr``), a ``collections.UserString``, an object
    passing as a ``str`` (a ``SimpleLazyObject``), ``bytes``, a number, a
    value of your own. Such a value is never read (no ``str()``, and a lazy
    one's function is not called). The first value of each type read so is
    logged at WARNING, once per process, naming its type (never its value):
    the log stays bounded whatever a request sends. Most come from Python
    code of your own (a ``contexts_for``, a ``contexts_from``, an
    ``rbac_context`` set in memory), which should give ``str`` contexts; a
    number a request body names is logged too. ``None`` (a JSON ``null``, a
    column without a value) names no context either, and is not logged. So
    no value can find a policy's context by hashing and comparing as its
    name (``"__SOME_CONTEXT__"`` included) without being that name.
    """
    kind = type(context)
    if kind is str or kind is _Unnamed:
        return context
    if issubclass(kind, str):
        return str.__str__(context)
    if context is not None:
        _log_unnamed(context)
    return _Unnamed(context)


def _exact_str(value):
    """The exact ``str`` of the characters of `value`, a ``str`` (subclasses
    included), or ``None`` for any other value. ``str.__str__`` reads the
    characters, not a subclass's ``__str__``, ``__hash__`` or ``__eq__``. Only
    `value`'s type is looked at (``isinstance`` would ask an object passing as
    a ``str``, a ``SimpleLazyObject``, for its ``__class__``, calling its
    function)."""
    kind = type(value)
    if kind is str:
        return value
    if issubclass(kind, str):
        return str.__str__(value)
    return None


#: The types of context already logged as naming no context, by name
#: (module, qualified name): each is logged once per process. By name, not the
#: type itself, so a type made again and again (``lazy()`` makes a
#: ``__proxy__`` class per call) is logged once and not kept alive; names are
#: fixed by code, not by requests, so the set stays small.
_LOGGED_TYPES: set[tuple[str, str]] = set()


def _log_unnamed(context):
    """Log that `context`, not a ``str``, names no context, if no value of
    its type was logged before: by its type, as its value is your data (and
    reading it could call a lazy function)."""
    kind = type(context)
    name = (kind.__module__, kind.__qualname__)
    if name in _LOGGED_TYPES:
        return
    _LOGGED_TYPES.add(name)
    logger.warning(
        'A context of type %s.%s is not a str: it names no context, so only a '
        'grant in every context ("*") reaches it. Give contexts as str (e.g. '
        'from contexts_for or contexts_from).',
        *name,
    )


def is_reserved_context(context):
    """
    True if `context` is in the reserved namespace: after NFKC normalisation,
    removing invisible characters (Unicode categories Cf, Cc, Mn and Me, and the
    filler characters in `_INVISIBLE_FILLERS`) and stripping whitespace, it starts
    with `RESERVED_CONTEXT_PREFIX` or is `_ANY_CONTEXT` ("*"). It is read as
    :func:`context_name` reads it, without logging: a ``str`` (subclasses
    included) by its characters. A context that is not a ``str`` (a lazy
    string, a ``UserString``, ``bytes``, a number, a value of your own) is
    never reserved: it names no context, so only a grant in every context
    (``"*"``) reaches it.
    """
    context = _exact_str(context)
    if context is None:
        return False
    normalized = unicodedata.normalize("NFKC", context)
    visible = "".join(
        c
        for c in normalized
        if c not in _INVISIBLE_FILLERS
        and unicodedata.category(c) not in _INVISIBLE_CATEGORIES
    )
    visible = visible.strip()
    return visible.startswith(RESERVED_CONTEXT_PREFIX) or visible == _ANY_CONTEXT


def as_contexts(value):
    """`value`, contexts as a ``contexts_from`` or a caller gives them, in the
    one shape every check reads.

    ``None`` stays ``None`` (no context written). An array
    (:func:`scoped_rbac.bodies.is_array`) or any other iterable (a set, a
    generator, a ``QuerySet``, an iterable of your own) is a list of its items.
    One context, not a list of its characters or items, is: a sequence that is
    not an array (a ``str``, ``bytes``, ``UserString``, ...); a lazy value,
    never evaluated (a type registered with :func:`register_lazy_types`; under
    Django, a ``Promise``, e.g. ``gettext_lazy``, or a ``LazyObject``, e.g. a
    ``SimpleLazyObject``, even one standing for a list); and any value that
    cannot be iterated (a number, an object). It is told by `value`'s type.
    Django's lazy types are registered when ``scoped_rbac.conf`` is imported, or
    here at a call if Django's ``django.utils.functional`` is already loaded. A
    context that is not a ``str`` then names no context (:func:`context_name`)."""
    if value is None:
        return None
    _register_loaded_django_lazy_types()
    kind = type(value)
    if issubclass(kind, LAZY_TYPES):
        return [value]
    if bodies.is_array(value):
        return list(value)
    if issubclass(kind, Sequence):
        return [value]
    try:
        items = iter(value)
    except TypeError:  # not iterable: one value
        return [value]
    return list(items)


def usable_contexts(contexts: Iterable[str]) -> list[str]:
    """`contexts` as given, without the reserved ones
    (:func:`is_reserved_context`, which reads each as :func:`context_name`
    does): an object's context of ``__SOME_CONTEXT__`` (where every grant is
    also held), ``"*"`` or ``__x`` grants nothing. Every object check and the
    per-object list path read an object's contexts through it; the policy is
    then looked up by each one's :func:`context_name`. An object's contexts
    are not flattened: an array among them names no context (only ``"*"``
    reaches it), as before."""
    return [c for c in as_contexts(contexts) or () if not is_reserved_context(c)]
