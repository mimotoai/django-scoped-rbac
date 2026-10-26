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
from typing import Any

__all__ = ["decode_json", "check_read_alike"]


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
    parsed = json.loads(text, parse_constant=_reject_constant)
    check_read_alike(body, parsed, encoding)
    return parsed


def check_read_alike(body: bytes, parsed: Any, encoding: str) -> None:
    """
    Raise ``ValueError`` when ``json.loads(body)`` (ninja's parser) reads
    `body` as another value than `parsed`, its reading as `encoding`. A body
    ``json.loads`` cannot read passes: no payload is validated from it.
    """
    try:
        as_bytes_read = json.loads(body)
    except (ValueError, RecursionError):
        return
    if not _same(as_bytes_read, parsed):
        raise ValueError(
            f"the body reads as another value than as {encoding!r} declares it"
        )


def _same(a: Any, b: Any) -> bool:
    """JSON values equal, ``NaN`` equal to itself (DRF's ``STRICT_JSON = False``
    reads it), and ``1`` not equal to ``1.0`` or ``True``."""
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(_same(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(map(_same, a, b))
    if isinstance(a, float) and a != a:
        return b != b
    return a == b
