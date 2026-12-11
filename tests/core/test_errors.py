"""AccessError: the defaults a subclass skipping ``__init__`` reads, and the
reasons computed once."""

import copy
import pickle
import traceback

import pytest

from scoped_rbac.errors import AccessDenied, AccessError, ObjectNotFound


class Skipping(AccessError):
    default_message = "skipped"

    def __init__(self):  # does not call AccessError.__init__
        pass


def test_subclass_skipping_init_reads_defaults():
    exc = Skipping()
    assert exc.message == "skipped"
    assert exc.reasons == ()
    assert exc.code == "permission_denied"


def test_unknown_attribute_is_a_plain_attribute_error():
    with pytest.raises(AttributeError, match="nope"):
        _ = AccessDenied().nope


def test_reasons_function_attribute_error_propagates_as_itself():
    def broken():
        return None.foo

    exc = AccessDenied(reasons=broken)
    with pytest.raises(AttributeError) as info:
        _ = exc.reasons
    assert "NoneType" in str(info.value)
    assert "broken" in "".join(traceback.format_tb(info.value.__traceback__))


def test_reasons_function_computed_once_and_kept():
    calls = []

    def compute():
        calls.append(1)
        return ["a", "b"]

    exc = AccessDenied(reasons=compute)
    assert calls == []
    assert exc.reasons == ("a", "b")
    assert exc.reasons == ("a", "b")
    assert calls == [1]


def test_reasons_given_as_messages():
    assert AccessDenied(reasons=["x"]).reasons == ("x",)


def test_message_assignable_and_defaults():
    exc = ObjectNotFound()
    assert exc.message == ObjectNotFound.default_message
    exc.message = "changed"
    assert exc.message == "changed"
    assert AccessDenied("given").message == "given"


def test_str():
    assert str(AccessDenied("given")) == "given"
    assert str(ObjectNotFound()) == "Not found."


def test_pickle_and_copy_keep_message_and_reasons():
    exc = AccessDenied("given", reasons=["r"])
    for clone in (pickle.loads(pickle.dumps(exc)), copy.copy(exc)):
        assert clone.message == "given"
        assert clone.reasons == ("r",)
