"""
JSON request bodies as both front ends read them, so that they accept and
refuse the same bodies. It imports neither framework.

DRF's ``JSONParser`` decodes a body with its declared ``charset`` (else
``DEFAULT_CHARSET``) and parses the text; ninja's parser (and so a typed payload
parameter) parses the bytes with ``json.loads``, which ignores the charset and
detects UTF-8, UTF-16 or UTF-32. A body both read, as different values (UTF-8
declared as latin-1, say), is refused by both front ends: what is authorized
must be what is validated, in either.
"""

import codecs
import io
import json
from collections import UserString
from collections.abc import Sequence
from typing import Any

__all__ = ["decode_json", "check_read_alike", "is_json_media_type", "is_array"]


def is_json_media_type(media_type) -> bool:
    """Whether `media_type` (without parameters) is JSON as both front ends
    send it: ``application/json`` or a ``+json`` type (e.g.
    ``application/problem+json``)."""
    return isinstance(media_type, str) and (
        media_type == "application/json" or media_type.endswith("+json")
    )


def _reject_constant(name):
    raise ValueError(f"{name} is not JSON")


def decode_json(body: bytes, encoding: str) -> Any:
    """
    `body` read as DRF's ``JSONParser`` reads it with its default (strict)
    settings: `encoding` must be a text encoding, the body is decoded with it,
    and the text parsed as JSON (a byte-order mark is an error; ``NaN`` and the
    infinities are not JSON); then :func:`check_read_alike`. ``ValueError`` (a
    ``UnicodeDecodeError`` included) for a body DRF's front end answers with a
    400 ``parse_error``.
    """
    try:
        # As DRF's get_encoding: str.encode rejects a codec that is not a
        # text encoding (e.g. "hex", "bz2_codec"), which codecs.getreader takes.
        "".encode(encoding)
    except (LookupError, UnicodeError):
        raise ValueError(f"unsupported charset {encoding!r}") from None
    text = codecs.getreader(encoding)(io.BytesIO(body)).read()
    try:
        parsed = json.loads(text, parse_constant=_reject_constant)
    except RecursionError:
        # Nested deeper than the interpreter can parse: a 400, as DRF's
        # RbacJSONParser answers it, not a 500.
        raise ValueError("the body is nested too deeply") from None
    check_read_alike(body, parsed, encoding)
    return parsed


def check_read_alike(body: bytes, parsed: Any, encoding: str) -> None:
    """
    Raise ``ValueError`` when ``json.loads(body)`` (ninja's parser) reads
    `body` as another value than `parsed`, its reading as `encoding`. A body
    ``json.loads`` cannot read passes: no payload is validated from it.

    A body read as UTF-8 (or ASCII) is not read again: the readings agree.
    One that parsed as UTF-8 JSON has no byte-order mark and no NUL byte (JSON
    text has none outside strings, and a strict reading refuses one inside),
    so ``json.loads`` of its bytes detects UTF-8 too.
    """
    try:
        if codecs.lookup(encoding).name in _READ_ALIKE_ENCODINGS:
            return
    except LookupError:
        pass
    try:
        as_bytes_read = json.loads(body)
    except (ValueError, RecursionError):
        return
    if not _same(as_bytes_read, parsed):
        raise ValueError(
            f"the body reads as another value than as {encoding!r} declares it"
        )


_READ_ALIKE_ENCODINGS = ("utf-8", "ascii")


def _same(a: Any, b: Any) -> bool:
    """JSON values equal, ``NaN`` equal to itself (DRF's ``STRICT_JSON = False``
    reads it), and ``1`` not equal to ``1.0`` or ``True``. Iterative, so any
    depth ``json.loads`` parses is compared."""
    pending = [(a, b)]
    while pending:
        a, b = pending.pop()
        if type(a) is not type(b):
            return False
        if isinstance(a, dict):
            if a.keys() != b.keys():
                return False
            pending.extend((a[key], b[key]) for key in a)
        elif isinstance(a, list):
            if len(a) != len(b):
                return False
            pending.extend(zip(a, b, strict=True))
        elif isinstance(a, float) and a != a:
            if b == b:
                return False
        elif a != b:
            return False
    return True


# Arrays of values


#: A JSON body's values that are not arrays, told without the (slower)
#: ``Sequence`` check: a body's contexts may be many of them.
_JSON_SCALARS = frozenset({str, dict, int, float, bool, type(None)})

#: The sequences that are one value, not an array of values.
_SCALAR_SEQUENCES = (str, bytes, bytearray, memoryview, UserString)


def is_array(value) -> bool:
    """
    Whether `value` is an array of values, as the checks read the contexts a
    body writes: any ``collections.abc.Sequence`` (a ``list``, a ``tuple``, a
    sequence of your own, ...) but a string, which is one value: a ``str``,
    ``bytes``, ``bytearray``, ``memoryview`` or ``collections.UserString``
    (subclasses included, e.g. a ``StrEnum`` member or a ``SafeString``), or
    any other string-like sequence, one whose first item is of its own type,
    one long and equal to its own first item (as each character of a ``str``
    is a ``str``). An empty sequence of your own is an (empty) array. It is
    told by `value`'s type: an object only passing as a sequence (a
    ``SimpleLazyObject``, whose ``__class__`` would evaluate it) is one
    value, not evaluated.
    """
    kind = type(value)
    if kind is list or kind is tuple:
        return True
    if kind in _JSON_SCALARS:
        return False
    if not issubclass(kind, Sequence) or issubclass(kind, _SCALAR_SEQUENCES):
        return False
    return not _is_string_like(value)


def _is_string_like(value) -> bool:
    """Whether the sequence `value` is made of items like itself, each one
    long and its own only item: a string of characters."""
    try:
        if len(value) == 0:
            return False
        first = value[0]
        return type(first) is type(value) and len(first) == 1 and first[0] == first
    except Exception:  # a sequence that cannot be read so: not string-like
        return False
