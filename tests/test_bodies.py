"""scoped_rbac.bodies: JSON bodies read alike by both front ends, and the DRF
front end's RbacJSONParser."""

import io
import math

import pytest
from rest_framework.exceptions import ParseError
from rest_framework.parsers import JSONParser

from scoped_rbac import bodies
from scoped_rbac.rest import AccessControlledModelViewSet, RbacJSONParser

TEXT = '{"rbac_context": "A", "name": "\u00e9t\u00e9 \u20ac"}'

BODIES = [
    (TEXT.encode(), "utf-8"),
    (TEXT.encode("utf-16"), "utf-16"),
    (TEXT.encode("utf-16"), "utf-8"),
    (b"\xef\xbb\xbf" + TEXT.encode(), "utf-8"),
    (b"\xef\xbb\xbf" + TEXT.encode(), "utf-8-sig"),
    (TEXT.encode("latin-1", "replace"), "latin-1"),
    (TEXT.encode("latin-1", "replace"), "utf-8"),
    (b'{"n": NaN}', "utf-8"),
    (b"[1, 2.5, true, null]", "utf-8"),
    (b"not json", "utf-8"),
    (TEXT.encode(), "hex"),
]


def parse(parser, body, encoding):
    try:
        return parser.parse(io.BytesIO(body), None, {"encoding": encoding})
    except ParseError as exc:
        return ("ParseError", str(exc.detail))


@pytest.mark.parametrize("body, encoding", BODIES)
def test_rbac_json_parser_parses_as_drf_where_both_readings_agree(body, encoding):
    assert parse(RbacJSONParser(), body, encoding) == parse(
        JSONParser(), body, encoding
    )


@pytest.mark.parametrize(
    "body, encoding",
    [
        (TEXT.encode(), "latin-1"),  # "Ã©tÃ©" as declared, "été" as bytes
        (TEXT.encode(), "cp1252"),
    ],
)
def test_a_body_read_otherwise_than_declared_is_refused_by_both(body, encoding):
    # JSONParser reads it, as declared...
    assert isinstance(parse(JSONParser(), body, encoding), dict)
    # ...but json.loads of the bytes (ninja's parser) reads another value.
    refused = parse(RbacJSONParser(), body, encoding)
    assert refused[0] == "ParseError"
    assert refused[1].startswith("JSON parse error - ")
    with pytest.raises(ValueError):
        bodies.decode_json(body, encoding)


@pytest.mark.parametrize("body, encoding", BODIES)
def test_decode_json_refuses_what_drf_refuses(body, encoding):
    drf = parse(RbacJSONParser(), body, encoding)
    try:
        decoded = bodies.decode_json(body, encoding)
    except ValueError:
        assert isinstance(drf, tuple) and drf[0] == "ParseError"
    else:
        assert decoded == drf


def test_nan_reads_alike_when_drf_is_not_strict(monkeypatch):
    parser = RbacJSONParser()
    monkeypatch.setattr(parser, "strict", False)

    parsed = parse(parser, b'{"n": NaN}', "utf-8")

    assert math.isnan(parsed["n"])


@pytest.mark.parametrize(
    "a, b, same",
    [
        ({"a": [1, {"b": None}]}, {"a": [1, {"b": None}]}, True),
        ({"a": 1}, {"a": 1.0}, False),
        ({"a": 1}, {"a": True}, False),
        ([math.nan], [math.nan], True),
        ({"a": "é"}, {"a": "Ã©"}, False),
        ({"a": 1}, {"a": 1, "b": 2}, False),
    ],
)
def test_same(a, b, same):
    assert bodies._same(a, b) is same


def test_the_viewset_parses_with_rbac_json_parser():
    assert AccessControlledModelViewSet.parser_classes == [RbacJSONParser]


@pytest.mark.parametrize(
    "encoding, reads", [("utf-8", 0), ("UTF8", 0), ("ascii", 0), ("latin-1", 1)]
)
def test_a_utf8_body_is_not_read_twice(monkeypatch, encoding, reads):
    # Parsed as UTF-8 (or ASCII), json.loads of the bytes reads it alike.
    calls = []
    loads = bodies.json.loads

    def counting(*args, **kwargs):
        calls.append(args)
        return loads(*args, **kwargs)

    monkeypatch.setattr(bodies.json, "loads", counting)

    bodies.check_read_alike(b'{"a": 1}', {"a": 1}, encoding)

    assert len(calls) == reads


def _nested(depth):
    # Built without json.loads, whose own depth limit depends on the Python
    # version (3.11's C decoder honours the recursion limit, 3.12's doesn't).
    value = []
    for _ in range(depth - 1):
        value = [value]
    return value


def test_same_compares_any_depth():
    assert bodies._same(_nested(3000), _nested(3000))
    assert not bodies._same(_nested(3000), _nested(2999))


@pytest.mark.parametrize("depth", [900, 3000, 100000])
def test_a_deeply_nested_body_is_read_or_refused_never_an_error(depth):
    # Whatever layer the interpreter's depth limit stops (json.loads on 3.11
    # past ~1000 levels, on 3.12 and 3.13 past ~100000), the answer is the
    # parsed value or a parse error (400), never a RecursionError (500).
    body = b"[" * depth + b"]" * depth
    for encoding in ("utf-8", "latin-1"):
        try:
            assert bodies._same(bodies.decode_json(body, encoding), _nested(depth))
        except ValueError:
            pass
        parsed = parse(RbacJSONParser(), body, encoding)
        assert parsed[0] == "ParseError" or bodies._same(parsed, _nested(depth))


def test_a_body_nested_too_deeply_is_a_parse_error():
    body = b"[" * 100000 + b"]" * 100000
    with pytest.raises(ValueError):
        bodies.decode_json(body, "utf-8")
    refused = parse(RbacJSONParser(), body, "utf-8")
    assert refused == ("ParseError", "JSON parse error - the body is nested too deeply")
