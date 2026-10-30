"""
The contexts a request body writes, read from any sequence (#55): a
``collections.abc.Sequence`` that is not a string is an array of contexts
(``scoped_rbac.bodies.is_array``), not only a ``list`` or ``tuple``; a string
(``str``, ``bytes``, ``bytearray``, ``memoryview``, ``UserString``, or a
string-like sequence of your own) is one context. Contexts nested to any
depth are read iteratively, once each; contexts in a cycle are refused.
"""

import enum
import logging
import time
from collections import UserString
from collections.abc import Sequence

import pytest
from django.test import RequestFactory
from django.utils.functional import lazystr
from django.utils.safestring import SafeString
from django.utils.translation import gettext_lazy

from scoped_rbac import access
from scoped_rbac.bodies import is_array
from scoped_rbac.policy import Permission

from .deadline import deadline
from .helpers import EXAMPLE, grant
from .models import ExampleAccessControlledModel


class Contexts(Sequence):
    """A read-only sequence that is neither a ``list`` nor a ``tuple``."""

    def __init__(self, items):
        self._items = list(items)

    def __getitem__(self, index):
        return self._items[index]

    def __len__(self):
        return len(self._items)


class Chars(Sequence):
    """A string-like sequence: each item is a one-item Chars equal to its own
    first item (as each character of a ``str`` is a ``str``)."""

    def __init__(self, text):
        self.text = text

    def __getitem__(self, index):
        return Chars(self.text[index])

    def __len__(self):
        return len(self.text)

    def __eq__(self, other):
        return isinstance(other, Chars) and other.text == self.text

    def __hash__(self):
        return hash(self.text)


class Unindexable(Sequence):
    """A sequence of your own that cannot be indexed."""

    def __getitem__(self, index):
        raise RuntimeError("not by index")

    def __len__(self):
        return 1

    def __iter__(self):
        return iter(["A"])


def raw(contexts):
    """`contexts` as given: a context that is not a string is read as naming
    no context (access.context_name); this is the value it stands for."""
    return [
        context.value if isinstance(context, access._Unnamed) else context
        for context in contexts
    ]


def nest(value, depth):
    """`value` in `depth` nested lists."""
    for _ in range(depth):
        value = [value]
    return value


STRING_LIKE = [
    pytest.param(enum.StrEnum("Names", ["A"]).A, id="StrEnum"),
    pytest.param(SafeString("A"), id="SafeString"),
    pytest.param(UserString("A"), id="UserString"),
    pytest.param(UserString(""), id="empty-UserString"),
    pytest.param(Chars("AB"), id="string-like"),
    pytest.param(b"AB", id="bytes"),
    pytest.param(bytearray(b"AB"), id="bytearray"),
    pytest.param(memoryview(b"AB"), id="memoryview"),
]


# What is an array of contexts


def test_is_array_takes_any_sequence_but_a_string():
    for value in ([], (), Contexts([]), Contexts(["A"]), range(1), Unindexable()):
        assert is_array(value)
    for value in ("ab", b"ab", bytearray(b"ab"), memoryview(b"ab"), {}, 1, None):
        assert not is_array(value)


@pytest.mark.parametrize("value", STRING_LIKE)
def test_a_string_like_value_is_one_context(value):
    assert not is_array(value)
    assert access.body_contexts({"rbac_context": value}) == [value]
    assert access.as_contexts(value) == [value]
    with deadline(2):
        assert raw(access._flattened([value])) == [value]


class Loose(Contexts):
    """A sequence whose == compares only the type (a sloppy __eq__)."""

    def __eq__(self, other):
        return isinstance(other, Loose)

    __hash__ = None


def test_a_first_item_longer_than_one_is_not_string_like():
    assert is_array(Loose([Loose([Loose(["A"]), "B"])]))


class SubChars(Contexts):
    """A string-like subclass of Contexts."""

    def __init__(self, text):
        super().__init__(text)
        self.text = text

    def __getitem__(self, index):
        return SubChars(self.text[index])

    def __eq__(self, other):
        return isinstance(other, SubChars) and other.text == self.text

    def __hash__(self):
        return hash(self.text)


def test_a_first_item_of_a_subtype_does_not_make_an_array_string_like():
    # "Of its own type" is the exact type.
    value = Contexts([SubChars("A"), "B"])

    assert is_array(value)
    assert raw(access._flattened([value])) == [SubChars("A"), "B"]


def test_a_sequence_holding_one_of_its_own_type_is_an_array():
    nested = Contexts([Contexts(["A"])])

    assert is_array(nested)
    assert list(access._flattened([nested])) == ["A"]


# The issue's test, and the helpers reading a body's contexts


def test_body_contexts_reads_each_context_of_a_read_only_sequence():
    assert access.body_contexts({"rbac_context": Contexts(["A", "B"])}) == ["A", "B"]


def test_contexts_body_takes_any_sequence_as_a_list_body():
    items = Contexts([{"rbac_context": "A"}])

    assert access.contexts_body(items) is items
    assert access.contexts_body(("x",)) == ("x",)
    for scalar in ("x", b"x", bytearray(b"x"), memoryview(b"x"), 1, None):
        assert access.contexts_body(scalar) == {}


def test_contexts_of_each_takes_any_sequence_as_a_list_body():
    @access.contexts_of_each
    def contexts_from(item):
        return item.get("c")

    items = Contexts([{"c": "A"}, {"c": Contexts(["B", "A"])}, "x", {}])

    assert contexts_from(items) == ["A", "B"]
    assert contexts_from(("y", {"c": "C"})) == ["C"]


@pytest.mark.parametrize(
    "value, contexts",
    [
        ("AB", ["AB"]),
        (b"AB", [b"AB"]),
        (UserString("AB"), [UserString("AB")]),
        (("A", "B"), ["A", "B"]),
        (Contexts(["A", "B"]), ["A", "B"]),
        ({"A"}, ["A"]),
        (None, None),
    ],
    ids=["str", "bytes", "UserString", "tuple", "sequence", "set", "none"],
)
def test_as_contexts_reads_a_string_as_one_context(value, contexts):
    assert access.as_contexts(value) == contexts


def test_as_contexts_reads_any_other_iterable_as_a_list():
    assert access.as_contexts(iter(["A", "B"])) == ["A", "B"]
    assert access.as_contexts(n for n in "AB") == ["A", "B"]


def test_ninja_gives_contexts_from_a_list_body_of_any_sequence(rf):
    # As a parser reading a JSON array as another sequence would leave it.
    from scoped_rbac.ninja import blocks

    request = rf.post("/", data="[]", content_type="application/json")
    items = Contexts([{"rbac_context": "A"}])
    setattr(request, blocks._PARSED_BODY_ATTR, items)

    assert blocks._contexts_content(request) is items


# Contexts nested in arrays: iteratively, once each; cycles refused


def test_flattened_reads_any_sequence_but_strings():
    contexts = [
        Contexts(["A", Contexts(["B"]), ("C",)]),
        "D",
        b"E",
        bytearray(b"F"),
    ]

    assert raw(access._flattened(contexts)) == ["A", "B", "C", "D", b"E", b"F"]


DEEP = 50_000


def test_flattened_needs_no_recursion():
    # Quickly too: a list is an array without the string-like test (whose
    # comparisons of nested lists cost the depth at every level).
    with deadline(2):
        assert list(access._flattened([nest("A", DEEP), "B"])) == ["A", "B"]


def _flattening_time(depth, count=400_000):
    contexts = [nest(["A"] * count, depth)]
    started = time.process_time()
    assert sum(1 for _ in access._flattened(contexts)) == count
    return time.process_time() - started


def test_flattened_is_linear():
    # Each value is read once, whatever its depth: a "yield from" chain
    # through 900 levels cost each 900 steps, 59 to 325 times as much as one
    # through 9 (and as reading them once does).
    shallow = min(_flattening_time(9) for _ in range(3))
    deep = min(_flattening_time(900) for _ in range(3))

    assert deep < 12 * shallow


def test_a_deeply_nested_reserved_context_is_refused():
    with deadline(2), pytest.raises(access.ReservedContext):
        access.check_not_reserved(access._flattened([nest("__x", DEEP)]))


def test_contexts_nested_in_a_cycle_are_refused(caplog):
    cyclic = ["A"]
    cyclic.append(cyclic)
    # (One holding only itself would be string-like, one value: no cycle.)
    inner = Contexts(["C"])
    inner._items.append(inner)

    for contexts in ([cyclic], [Contexts(["B", inner])]):
        caplog.clear()
        with deadline(2), pytest.raises(access.AccessDenied):
            list(access._flattened(contexts))
        (record,) = [r for r in caplog.records if r.levelno == logging.ERROR]
        assert "cycle" in record.getMessage()


class Endless(Sequence):
    """A sequence of your own whose one item is a new Endless on each read:
    nested without end, though no array holds itself."""

    def __getitem__(self, index):
        if index == 0:
            return Endless()
        raise IndexError(index)

    def __len__(self):
        return 1


class Unreadable(Sequence):
    """A sequence of your own that raises when read."""

    def __getitem__(self, index):
        raise RuntimeError("cannot be read")

    def __len__(self):
        return 2


@pytest.mark.parametrize(
    "contexts, level, message",
    [
        # Any client's JSON may nest that deep (on Python 3.14): a warning.
        ([Endless()], logging.WARNING, "deep"),
        # Only code of your own makes these: an error, with its traceback.
        (["A", Unreadable()], logging.ERROR, "cannot be read"),
        ([Contexts(["A", Unreadable()])], logging.ERROR, "cannot be read"),
    ],
    ids=["endless", "unreadable", "nested-unreadable"],
)
def test_contexts_that_cannot_be_read_to_the_end_are_refused(
    contexts, level, message, caplog
):
    with deadline(10), pytest.raises(access.AccessDenied):
        list(access._flattened(contexts))

    (record,) = [r for r in caplog.records if r.levelno >= logging.WARNING]
    assert record.levelno == level and message in record.getMessage()


def test_a_deadline_while_reading_contexts_is_not_a_refusal():
    # The tests' deadline (a TimeoutError) passes through: a check that never
    # ends fails its test rather than reading as a refusal.
    class Slow(Sequence):
        def __getitem__(self, index):
            raise TimeoutError("took too long")

        def __len__(self):
            return 2

    with pytest.raises(TimeoutError):
        list(access._flattened([Slow()]))


def test_contexts_as_deep_as_json_reads_are_read():
    # json.loads reads arrays nested about 10 000 deep, not 20 000.
    assert list(access._flattened([nest("A", 20_000)])) == ["A"]


def test_contexts_repeated_but_not_in_a_cycle_are_read():
    shared = ["A"]

    assert list(access._flattened([shared, [shared, shared]])) == ["A"] * 3


# The request-level check


def _request(user):
    request = RequestFactory().post("/")
    request.user = user
    return request


POST = Permission("http.POST", EXAMPLE)


@pytest.mark.django_db
def test_a_nested_value_of_the_column_needs_its_grant_too(user):
    grant(user, {"http.POST": [EXAMPLE]}, "A")
    column = ["A", ["B"]]

    with pytest.raises(access.AccessDenied):
        access.authorize_request(
            _request(user), POST, column, {"rbac_context": column}, list_request=False
        )


@pytest.mark.django_db
def test_the_repeated_column_check_reads_any_sequence(user):
    grant(user, {"http.POST": [EXAMPLE]}, "A")
    resource = {"rbac_context": Contexts(["A", "B"])}

    with pytest.raises(access.AccessDenied):
        access.authorize_request(
            _request(user), POST, ["A"], resource, list_request=False
        )

    grant(user, {"http.POST": [EXAMPLE]}, "B")
    access.authorize_request(
        _request(user), POST, [Contexts(["A", "B"])], resource, list_request=False
    )


@pytest.mark.django_db
def test_a_context_in_a_cycle_is_refused_by_the_check(user):
    grant(user, {"http.POST": [EXAMPLE]}, "A")
    cyclic = ["A"]
    cyclic.append(cyclic)

    with deadline(2), pytest.raises(access.AccessDenied):
        access.authorize_request(_request(user), POST, [cyclic], {}, list_request=False)


@pytest.mark.django_db
def test_contexts_of_one_hash_are_read_in_linear_time(user):
    # Ints sharing one hash (as a JSON body can hold): each is a context of
    # its own, read once; a set of them would cost the square of their number.
    grant(user, {"http.POST": [EXAMPLE]}, "A")
    colliding = [1 + k * (2**61 - 1) for k in range(1, 32_001)]

    with deadline(10), pytest.raises(access.AccessDenied):
        access.authorize_request(
            _request(user),
            POST,
            colliding,
            {"rbac_context": colliding},
            list_request=False,
        )


# Reserved contexts named by a string-like value


RESERVED_LIKE = [
    pytest.param(UserString("__SOME_CONTEXT__"), id="some-context"),
    pytest.param(UserString("*"), id="any-context"),
    pytest.param(UserString("__x"), id="prefixed"),
    pytest.param(lazystr("__SOME_CONTEXT__"), id="lazy-some-context"),
    pytest.param(lazystr("*"), id="lazy-any-context"),
    pytest.param(gettext_lazy("__x"), id="lazy-prefixed"),
]


class Text(Sequence):
    """A string-like value of your own that hashes and compares as its str
    (so it would find a policy's context of that name)."""

    def __init__(self, text):
        self.text = text

    def __getitem__(self, index):
        return Text(self.text[index])

    def __len__(self):
        return len(self.text)

    def __eq__(self, other):
        if isinstance(other, str | Text):
            return str(other) == self.text
        return NotImplemented

    def __hash__(self):
        return hash(self.text)

    def __str__(self):
        return self.text


@pytest.mark.parametrize("context", RESERVED_LIKE)
def test_a_string_like_reserved_context_is_reserved(context):
    assert access.is_reserved_context(context)
    assert access.usable_contexts([context, "A"]) == ["A"]
    with pytest.raises(access.ReservedContext):
        access.check_not_reserved(access._flattened([context]))
    with pytest.raises(access.ReservedContext):
        access.check_not_reserved(access._flattened([Contexts([context])]))


def test_a_lazy_string_is_one_context():
    (context,) = access.as_contexts(lazystr("AB"))

    assert str(context) == "AB"
    assert access.body_contexts({"rbac_context": lazystr("AB")}) == ["AB"]


@pytest.mark.django_db
@pytest.mark.parametrize(
    "context, allowed",
    [
        (lazystr("A"), True),
        (UserString("A"), True),
        (Text("A"), False),  # not a str: no named context
        (b"A", False),
        (memoryview(bytearray(b"A")), False),  # unhashable: no 500
        (Text("__SOME_CONTEXT__"), False),
    ],
    ids=str,
)
def test_only_a_string_names_a_context(user, context, allowed):
    grant(user, {"http.POST": [EXAMPLE], "http.GET": [EXAMPLE]}, "A")
    get = Permission("http.GET", EXAMPLE)
    obj = ExampleAccessControlledModel(name="x", rbac_context="A")

    assert access.may_request(_request(user), POST, [context]) is allowed
    assert access.may_act_on(_request(user), get, obj, [context]) is allowed
    assert access.may_act_on(_request(user), get, obj, context) is allowed


@pytest.mark.django_db
@pytest.mark.parametrize(
    "context", [Text("B"), b"B", 5, None, memoryview(bytearray(b"B"))], ids=repr
)
def test_a_context_that_is_not_a_string_is_granted_by_any_context(user, context):
    from .helpers import assign, make_role

    assign(user, make_role({"http.POST": [EXAMPLE]}), "*")

    assert access.may_request(_request(user), POST, [context])


def test_a_model_writing_reserved_contexts_is_refused_after_the_save():
    class Saved:
        rbac_context = "A"
        rbac_contexts = [["B", [UserString("__x")]]]

    with pytest.raises(access.ReservedContext):
        access.check_not_reserved(access.written_contexts(Saved()))
    assert access.written_contexts(Saved()) == ["A", "B", "__x"]


def test_bytes_are_not_a_reserved_context():
    # They match no context of a policy (whose contexts are strings).
    assert not access.is_reserved_context(b"__x")
    assert not access.is_reserved_context(memoryview(b"*"))


@pytest.mark.django_db
@pytest.mark.parametrize("context", RESERVED_LIKE)
def test_an_object_in_a_string_like_reserved_context_is_not_readable(user, context):
    grant(user, {"http.GET": [EXAMPLE]}, "A")
    obj = ExampleAccessControlledModel(name="x", rbac_context="A")
    get = Permission("http.GET", EXAMPLE)

    assert not access.may_act_on(_request(user), get, obj, context)
    assert not access.may_act_on(_request(user), get, obj, [context])


def test_the_operators_fixture_registers_after_a_lookup(operators):
    from scoped_rbac import conf

    operators("first", lambda resource, configuration: True)
    assert "first" in conf.operators()

    operators("second", lambda resource, configuration: True)

    assert {"first", "second"} <= set(conf.operators())
