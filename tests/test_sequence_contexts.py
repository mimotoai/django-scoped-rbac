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
from django.utils.functional import SimpleLazyObject, lazy, lazystr
from django.utils.safestring import SafeString
from django.utils.translation import gettext_lazy

from scoped_rbac import access
from scoped_rbac.bodies import is_array
from scoped_rbac.policy import Permission

from .deadline import deadline
from .helpers import EXAMPLE, grant, granted
from .models import ExampleAccessControlledModel
from .sequences import (
    Chars,
    Contexts,
    Ctx,
    Endless,
    Impostor,
    ImpostorUserString,
    Text,
    Unindexable,
    Unreadable,
    nest,
    raw,
)

STRING_LIKE = [
    pytest.param(enum.StrEnum("Names", ["A"]).A, id="StrEnum"),
    pytest.param(SafeString("A"), id="SafeString"),
    pytest.param(UserString("A"), id="UserString"),
    pytest.param(UserString(""), id="empty-UserString"),
    pytest.param(Chars("AB"), id="sequence-of-items-of-its-own-type"),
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


def _contexts_of_each_c(body):
    return access.contexts_of_each(lambda item: item.get("c"))(body)


def test_contexts_of_each_keeps_the_order_of_each_str_once():
    body = [{"c": ["B", "A"]}, {"c": ["A", "C", "B"]}, {"c": "C"}]

    assert _contexts_of_each_c(body) == ["B", "A", "C"]


def test_contexts_of_each_does_not_compare_a_lazy_value():
    calls = []
    lazy_b = lazy(_counted(calls, "B"), str)()
    simple_lazy_b = SimpleLazyObject(_counted(calls, "B"))

    contexts = _contexts_of_each_c(
        [{"c": ["B", lazy_b, simple_lazy_b]}, {"c": [lazy_b, "B"]}]
    )

    assert calls == []
    assert contexts[0] == "B" and type(contexts[0]) is str
    assert len(contexts) == 4
    assert contexts[1] is lazy_b and contexts[2] is simple_lazy_b
    assert contexts[3] is lazy_b


class HashingAsReserved(str):
    """A str subclass that hashes as "__x" and equals any value."""

    def __hash__(self):
        return hash("__x")

    def __eq__(self, other):
        return True


@pytest.mark.parametrize(
    "equal",
    [
        pytest.param(UserString("__x"), id="UserString-__x"),
        pytest.param(Text("__x"), id="sequence-hashing-and-comparing-as-__x"),
        pytest.param(Impostor("A"), id="str-subclass-equal-to-any-value"),
        # Kept by its characters "A", not as the object (equal to "__x").
        pytest.param(
            HashingAsReserved("A"), id="str-subclass-hashing-and-comparing-as-__x"
        ),
    ],
)
def test_contexts_of_each_keeps_a_reserved_str_beside_a_value_equal_to_it(equal):
    contexts = _contexts_of_each_c([{"c": [equal]}, {"c": ["__x"]}])

    assert "__x" in [c for c in contexts if type(c) is str]
    with pytest.raises(access.ReservedContext):
        access.check_not_reserved(access._flattened(contexts))


def test_contexts_of_each_is_linear():
    # CPU time (no preemption noise): quadratic, it takes about 20 s.
    body = [{"c": [str(n), str(n)]} for n in range(50_000)]

    with deadline(10, cpu=True):
        assert len(_contexts_of_each_c(body)) == 50_000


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
def test_as_contexts_reads_a_string_as_one_context_and_an_array_as_its_items(
    value, contexts
):
    assert access.as_contexts(value) == contexts


def test_as_contexts_reads_any_other_iterable_as_a_list():
    assert access.as_contexts(iter(["A", "B"])) == ["A", "B"]
    assert access.as_contexts(n for n in "AB") == ["A", "B"]
    assert access.as_contexts(Iterated(["A", "B"])) == ["A", "B"]
    assert access.as_contexts({"A": 1, "B": 2}.keys()) == ["A", "B"]


@pytest.mark.django_db
def test_as_contexts_reads_a_queryset_as_a_list():
    for context in "AB":
        ExampleAccessControlledModel.objects.create(name="x", rbac_context=context)
    names = ExampleAccessControlledModel.objects.order_by("rbac_context")

    assert access.as_contexts(names.values_list("rbac_context", flat=True)) == [
        "A",
        "B",
    ]


class Iterated:
    """An iterable of your own (neither a sequence, a set nor an iterator)."""

    def __init__(self, items):
        self.items = list(items)

    def __iter__(self):
        return iter(self.items)


class Spelled(Iterated):
    """An iterable of your own that iterates to the characters of a string
    and equals it (as a lazy string does): its items are its contexts."""

    def __init__(self, text):
        super().__init__(text)
        self.text = text

    def __eq__(self, other):
        return other == self.text

    def __hash__(self):
        return hash(self.text)


class Unequal(Iterated):
    """An iterable of your own iterating to characters, that cannot be
    compared: its items are its contexts."""

    def __eq__(self, other):
        raise RuntimeError("cannot be compared")

    __hash__ = None


@pytest.mark.parametrize(
    "make",
    [
        pytest.param(lambda: Spelled("AB"), id="string-like-iterable"),
        pytest.param(lambda: Unequal("AB"), id="incomparable-iterable"),
    ],
)
def test_as_contexts_reads_an_iterable_of_your_own_as_its_items(make):
    # Only a Sequence that is not an array, or a lazy value, is one context.
    assert access.as_contexts(make()) == ["A", "B"]


def _five():
    return 5


@pytest.mark.parametrize(
    "make",
    [
        pytest.param(lambda: lazystr("AB"), id="lazystr-AB"),
        pytest.param(lambda: lazystr(""), id="empty-lazystr"),
        pytest.param(lambda: gettext_lazy("AB"), id="gettext_lazy-AB"),
        pytest.param(lambda: SimpleLazyObject(lambda: "AB"), id="SimpleLazyObject"),
        pytest.param(lambda: 5, id="int"),
        pytest.param(lambda: 1.5, id="float"),
        pytest.param(lambda: True, id="bool"),
        pytest.param(lambda: lazy(_five, int)(), id="lazy-int"),
        pytest.param(lambda: object(), id="object"),
    ],
)
def test_as_contexts_reads_a_string_a_lazy_value_or_a_scalar_as_one_context(make):
    # Not its characters, each of which would be a str naming a context.
    value = make()

    (context,) = access.as_contexts(value)

    assert context is value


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


def _flattening_time(depth, count=50_000):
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
    # An error of code of your own comes with its traceback.
    assert (record.exc_info is not None) is ("cannot be read" in message)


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
    # json.loads reads arrays nested about 10 000 deep on Python 3.12 and 3.13
    # (not 20 000), about 116 000 on 3.14, fewer than 1000 on 3.11.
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
def test_a_nested_value_of_the_column_is_refused(user):
    # An array in a list rbac_context names no context (InvalidContext, 400),
    # whatever the grants.
    grant(user, {"http.POST": [EXAMPLE]}, "A", "B")
    column = ["A", ["B"]]

    with pytest.raises(access.InvalidContext):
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


# A context name is a str and nothing else: any other value (a lazy string, a
# UserString, an object passing as a str, bytes, a number, ...) names no
# context, so only a grant in every context ("*") reaches it. It is never
# reserved, never read, and its type is logged once.

#: Values that are not a str, by what each would stand for read as a name.
NOT_A_STR_VALUES = [
    pytest.param(lambda: lazystr("A"), id="lazystr-A"),
    pytest.param(lambda: lazystr("__SOME_CONTEXT__"), id="lazystr-__SOME_CONTEXT__"),
    pytest.param(lambda: lazystr("*"), id="lazystr-*"),
    pytest.param(lambda: gettext_lazy("A"), id="gettext_lazy-A"),
    pytest.param(lambda: gettext_lazy("__x"), id="gettext_lazy-__x"),
    pytest.param(lambda: lazy(lambda: "A", str)(), id="lazy-str-A"),
    pytest.param(lambda: lazy(_five, int)(), id="lazy-int-5"),
    pytest.param(lambda: UserString("A"), id="UserString-A"),
    pytest.param(
        lambda: UserString("__SOME_CONTEXT__"), id="UserString-__SOME_CONTEXT__"
    ),
    pytest.param(lambda: UserString("*"), id="UserString-*"),
    pytest.param(
        lambda: ImpostorUserString("A"), id="UserString-A-whose-str-is-a-str-subclass"
    ),
    pytest.param(lambda: SimpleLazyObject(lambda: "A"), id="SimpleLazyObject-A"),
    pytest.param(lambda: SimpleLazyObject(lambda: "__x"), id="SimpleLazyObject-__x"),
    pytest.param(
        lambda: SimpleLazyObject(lambda: ["A"]), id="SimpleLazyObject-of-a-list-of-A"
    ),
    pytest.param(lambda: Text("A"), id="sequence-hashing-and-comparing-as-A"),
    pytest.param(
        lambda: Text("__SOME_CONTEXT__"),
        id="sequence-hashing-and-comparing-as-__SOME_CONTEXT__",
    ),
    pytest.param(lambda: b"A", id="bytes-A"),
    pytest.param(lambda: memoryview(bytearray(b"A")), id="unhashable-memoryview-A"),
    pytest.param(lambda: 5, id="int-5"),
    pytest.param(lambda: 1.5, id="float-1.5"),
    pytest.param(lambda: True, id="bool-True"),
    pytest.param(lambda: object(), id="object"),
]


def _counted(calls, value):
    def read():
        calls.append(value)
        return value

    return read


@pytest.mark.django_db
@pytest.mark.parametrize("everywhere", [False, True], ids=["in-names", "everywhere"])
@pytest.mark.parametrize("make", NOT_A_STR_VALUES)
def test_a_value_that_is_not_a_str_is_reached_only_by_any_context(
    user, make, everywhere
):
    granted(user, {"http.POST": [EXAMPLE], "http.GET": [EXAMPLE]}, everywhere)
    get = Permission("http.GET", EXAMPLE)
    obj = ExampleAccessControlledModel(name="x", rbac_context="A")

    assert access.may_request(_request(user), POST, [make()]) is everywhere
    assert access.may_act_on(_request(user), get, obj, [make()]) is everywhere
    assert access.may_act_on(_request(user), get, obj, make()) is everywhere
    assert access.may_act_in(_request(user), get, make(), obj) is everywhere


@pytest.mark.django_db
@pytest.mark.parametrize("everywhere", [False, True], ids=["in-names", "everywhere"])
def test_none_among_contexts_is_reached_only_by_any_context(user, everywhere):
    # (A bare None is no contexts: an object then is granted by no role.)
    granted(user, {"http.POST": [EXAMPLE], "http.GET": [EXAMPLE]}, everywhere)
    get = Permission("http.GET", EXAMPLE)
    obj = ExampleAccessControlledModel(name="x", rbac_context="A")

    assert access.may_request(_request(user), POST, [None]) is everywhere
    assert access.may_act_on(_request(user), get, obj, [None]) is everywhere
    assert access.may_act_in(_request(user), get, None, obj) is everywhere
    assert not access.may_act_on(_request(user), get, obj, None)


@pytest.mark.django_db
@pytest.mark.parametrize(
    "context, name",
    [
        pytest.param(Ctx.A, "A", id="str-Enum-A"),
        pytest.param(enum.StrEnum("Names", {"A": "A"}).A, "A", id="StrEnum-A"),
        pytest.param(SafeString("A"), "A", id="SafeString-A"),
        pytest.param(
            Impostor("B"), "B", id="str-subclass-hashing-as-__SOME_CONTEXT__-B"
        ),
    ],
)
def test_a_str_subclass_is_named_by_its_characters(user, context, name):
    grant(user, {"http.POST": [EXAMPLE], "http.GET": [EXAMPLE]}, "A")
    get = Permission("http.GET", EXAMPLE)
    obj = ExampleAccessControlledModel(name="x", rbac_context="A")
    named = access.context_name(context)

    assert type(named) is str and named == name
    assert access.may_request(_request(user), POST, [context]) is (name == "A")
    assert access.may_act_on(_request(user), get, obj, [context]) is (name == "A")


@pytest.mark.parametrize("make", NOT_A_STR_VALUES)
def test_a_value_that_is_not_a_str_is_not_reserved(make):
    context = make()

    assert not access.is_reserved_context(context)
    assert access.usable_contexts([context, "A"]) == [context, "A"]
    access.check_not_reserved(access._flattened([context]))
    access.check_not_reserved(access._flattened([Contexts([context])]))


@pytest.mark.parametrize(
    "context",
    [
        pytest.param(
            Impostor("__x"), id="str-subclass-hashing-as-__SOME_CONTEXT__-__x"
        ),
        pytest.param(SafeString("*"), id="SafeString-*"),
        pytest.param(
            enum.StrEnum("Names", {"A": "__SOME_CONTEXT__"}).A,
            id="StrEnum-__SOME_CONTEXT__",
        ),
    ],
)
def test_a_reserved_str_subclass_is_reserved(context):
    assert access.is_reserved_context(context)
    with pytest.raises(access.ReservedContext):
        access.check_not_reserved(access._flattened([context]))


def test_a_str_subclass_hashing_as_a_reserved_name_is_not_reserved():
    assert not access.is_reserved_context(Impostor("B"))


def test_usable_contexts_keeps_the_values_given():
    given, lazy_any = UserString("A"), lazystr("*")

    usable = access.usable_contexts([given, 5, "__x", lazy_any])

    assert len(usable) == 3
    assert usable[0] is given and usable[1] == 5 and usable[2] is lazy_any


@pytest.mark.django_db
@pytest.mark.parametrize(
    "everywhere", [False, True], ids=["granted-in-A", "granted-everywhere"]
)
def test_an_objects_contexts_nested_in_an_array_name_no_context(user, everywhere):
    # As on master: an object's contexts are not flattened (a body's are).
    from .helpers import assign, make_role

    grant(user, {"http.GET": [EXAMPLE]}, "A")
    if everywhere:
        assign(user, make_role({"http.GET": [EXAMPLE]}), "*")
    obj = ExampleAccessControlledModel(name="x", rbac_context="A")
    get = Permission("http.GET", EXAMPLE)

    assert access.may_act_on(_request(user), get, obj, [["A"]]) is everywhere


def test_a_contexts_from_returning_unreadable_contexts_refuses_them(caplog):
    assert access.call_contexts_from(lambda body: Unreadable(), {}) == []

    (record,) = [r for r in caplog.records if r.levelno == logging.ERROR]
    assert "cannot be read" in record.getMessage() and record.exc_info is not None


def test_a_deadline_while_reading_returned_contexts_is_raised():
    class Slow(Sequence):
        def __getitem__(self, index):
            raise TimeoutError("took too long")

        def __len__(self):
            return 2

    with pytest.raises(TimeoutError):
        access.call_contexts_from(lambda body: Slow(), {})


def test_a_model_writing_reserved_contexts_is_refused_after_the_save():
    class Saved:
        rbac_context = "A"
        rbac_contexts = [["B", ["__x"]]]

    with pytest.raises(access.ReservedContext):
        access.check_not_reserved(access.written_contexts(Saved()))
    assert access.written_contexts(Saved()) == ["A", "B", "__x"]


def test_a_model_writing_a_reserved_name_that_is_not_a_str_names_no_context():
    reserved = UserString("__x")

    class Saved:
        rbac_context = "A"
        rbac_contexts = [["B", [reserved]]]

    written = access.written_contexts(Saved())

    access.check_not_reserved(written)
    assert written[:2] == ["A", "B"] and raw(written[2:]) == [reserved]


def test_bytes_are_not_a_reserved_context():
    # They match no context of a policy (whose contexts are strings).
    assert not access.is_reserved_context(b"__x")
    assert not access.is_reserved_context(memoryview(b"*"))


class Unprintable(UserString):
    """A UserString whose str raises when read."""

    def __str__(self):
        raise RuntimeError("no str")


@pytest.mark.parametrize(
    "wrap",
    [
        pytest.param(lambda read: lazy(read, str)(), id="lazy-str"),
        pytest.param(SimpleLazyObject, id="SimpleLazyObject"),
        pytest.param(lambda read: Unprintable("A"), id="UserString-whose-str-raises"),
    ],
)
def test_a_value_that_is_not_a_str_is_not_read(wrap):
    # Neither its str nor its lazy function: naming it, or telling whether it
    # is reserved, reads only its type.
    calls = []
    context = wrap(_counted(calls, "__SOME_CONTEXT__"))

    assert isinstance(access.context_name(context), access._Unnamed)
    assert not access.is_reserved_context(context)
    assert calls == []


@pytest.mark.parametrize(
    "wrap, kind",
    [
        pytest.param(
            lambda read: lazy(read, str)(),
            "django.utils.functional.lazy.<locals>.__proxy__",
            id="lazy-str",
        ),
        pytest.param(
            SimpleLazyObject,
            "django.utils.functional.SimpleLazyObject",
            id="SimpleLazyObject",
        ),
        pytest.param(
            lambda read: UserString(read()),
            "collections.UserString",
            id="UserString",
        ),
    ],
)
def test_a_name_of_no_context_shows_only_its_type(wrap, kind):
    calls = []
    context = wrap(_counted(calls, "s3cret"))
    calls.clear()  # (a UserString reads its value when made)

    shown = repr(access.context_name(context))

    assert shown == f"<not a context name: a {kind}>"
    assert calls == []


def _warnings(caplog):
    return [
        r
        for r in caplog.records
        if r.name == "scoped_rbac.access" and r.levelno == logging.WARNING
    ]


def test_a_value_that_is_not_a_str_is_logged_once_without_its_value(caplog):
    context = UserString("s3cret")

    with caplog.at_level(logging.WARNING, logger="scoped_rbac.access"):
        named = access.context_name(context)
        access.context_name(named)  # read again: not logged again

    (record,) = _warnings(caplog)
    message = record.getMessage()
    assert "collections.UserString" in message
    assert "s3cret" not in message and "s3cret" not in repr(record.args)


@pytest.mark.parametrize("make", NOT_A_STR_VALUES)
def test_each_value_that_is_not_a_str_is_logged_by_its_type(caplog, make):
    context = make()

    with caplog.at_level(logging.WARNING, logger="scoped_rbac.access"):
        access.context_name(context)

    (record,) = _warnings(caplog)
    assert type(context).__qualname__ in record.getMessage()


@pytest.mark.parametrize(
    "context",
    [
        pytest.param("A", id="str"),
        pytest.param(enum.StrEnum("Names", {"A": "A"}).A, id="StrEnum"),
        pytest.param(Impostor("A"), id="str-subclass-hashing-as-__SOME_CONTEXT__"),
        pytest.param(None, id="None"),
    ],
)
def test_a_str_or_none_is_not_logged(caplog, context):
    with caplog.at_level(logging.WARNING, logger="scoped_rbac.access"):
        access.context_name(context)

    assert _warnings(caplog) == []


@pytest.mark.parametrize("make", NOT_A_STR_VALUES)
def test_whether_a_context_is_reserved_is_not_logged(caplog, make):
    with caplog.at_level(logging.WARNING, logger="scoped_rbac.access"):
        access.is_reserved_context(make())

    assert _warnings(caplog) == []


@pytest.mark.django_db
def test_a_type_is_logged_once_per_process(user, caplog):
    # Whatever the checks and however many values: the log is bounded.
    grant(user, {"http.POST": [EXAMPLE], "http.GET": [EXAMPLE]}, "A")
    for name in "xyz":
        ExampleAccessControlledModel.objects.create(name=name, rbac_context="A")
    get = Permission("http.GET", EXAMPLE)

    with caplog.at_level(logging.WARNING, logger="scoped_rbac.access"):
        with pytest.raises(access.AccessDenied):
            access.authorize_request(
                _request(user),
                POST,
                [UserString("A")] * 1000,
                {"rbac_context": [UserString("A"), 5]},
                list_request=False,
            )
        with pytest.raises(access.ObjectNotFound):
            access.check_object_access(
                _request(user),
                get,
                ExampleAccessControlledModel(name="x", rbac_context="A"),
                [UserString("A"), UserString("B")],
            )
        listed = access.filter_authorized(
            ExampleAccessControlledModel.objects.all(),
            access.policy_for(_request(user)),
            get,
            request=_request(user),
            contexts_for=lambda obj: [UserString(obj.rbac_context)],
        )
        assert list(listed) == []

    (record,) = _warnings(caplog)
    assert "collections.UserString" in record.getMessage()


def test_another_type_is_logged_once_more(caplog):
    with caplog.at_level(logging.WARNING, logger="scoped_rbac.access"):
        for context in (UserString("A"), 5, UserString("B"), 6, b"A"):
            access.context_name(context)

    assert [r.args[-1] for r in _warnings(caplog)] == ["UserString", "int", "bytes"]


# A lazy value (a Promise, a SimpleLazyObject) is one context, never evaluated:
# not to name it, nor to tell whether it is an array.

LAZY_KINDS = [
    pytest.param(
        lambda read: lazy(read, str)(),
        "__SOME_CONTEXT__",
        id="lazy-str-__SOME_CONTEXT__",
    ),
    pytest.param(lambda read: lazy(read, str)(), "AB", id="lazy-str-AB"),
    pytest.param(lambda read: lazy(read, list)(), ["A"], id="lazy-list-A"),
    pytest.param(lambda read: lazy(read, int)(), 5, id="lazy-int-5"),
    pytest.param(
        SimpleLazyObject, "__SOME_CONTEXT__", id="SimpleLazyObject-__SOME_CONTEXT__"
    ),
    pytest.param(SimpleLazyObject, ["A"], id="SimpleLazyObject-list-A"),
]


class LazySequence(SimpleLazyObject, Sequence):
    """A lazy object that is a Sequence too."""


def test_as_contexts_tells_a_lazy_value_before_a_sequence():
    calls = []
    context = LazySequence(_counted(calls, ["A", "B"]))

    (given,) = access.as_contexts(context)

    assert given is context and calls == []


class _Saved:
    """A saved object whose contexts a test sets."""

    def __init__(self, context):
        self.rbac_context = context
        self.rbac_contexts = [context]


def _authorize_lazy_in_column(request, context):
    try:
        access.authorize_request(
            request, POST, ["A"], {"rbac_context": ["A", context]}, list_request=False
        )
    except access.AccessError:
        pass


LAZY_READS = {
    "authorize_request-column": _authorize_lazy_in_column,
    "context_name": lambda request, c: access.context_name(c),
    "is_reserved_context": lambda request, c: access.is_reserved_context(c),
    "is_array": lambda request, c: is_array(c),
    "as_contexts": lambda request, c: access.as_contexts(c),
    "as_contexts-in-a-list": lambda request, c: access.as_contexts([c]),
    "body_contexts": lambda request, c: access.body_contexts({"rbac_context": c}),
    "call_contexts_from": lambda request, c: access.call_contexts_from(
        lambda body: c, {}
    ),
    "contexts_of_each": lambda request, c: access.contexts_of_each(lambda item: c)(
        [{}, {}]
    ),
    "_flattened": lambda request, c: list(access._flattened([c, [c]])),
    "usable_contexts": lambda request, c: access.usable_contexts(c),
    "usable_contexts-in-a-list": lambda request, c: access.usable_contexts([c]),
    "written_contexts": lambda request, c: access.written_contexts(_Saved(c)),
    "may_request": lambda request, c: access.may_request(request, POST, [c]),
    "may_act_on": lambda request, c: access.may_act_on(
        request,
        Permission("http.GET", EXAMPLE),
        ExampleAccessControlledModel(name="x", rbac_context="A"),
        [c],
    ),
}


@pytest.mark.django_db
@pytest.mark.parametrize("read", LAZY_READS)
@pytest.mark.parametrize("wrap, value", LAZY_KINDS)
def test_a_lazy_value_is_never_evaluated(user, wrap, value, read):
    grant(user, {"http.POST": [EXAMPLE], "http.GET": [EXAMPLE]}, "A")
    calls = []

    LAZY_READS[read](_request(user), wrap(_counted(calls, value)))

    assert calls == []


@pytest.mark.django_db
@pytest.mark.parametrize("wrap, value", LAZY_KINDS)
def test_a_lazy_value_is_one_context_that_names_no_context(user, wrap, value):
    # Even one standing for a list or a string: not read as an array, nor as
    # its characters, wherever contexts are read.
    granted(user, {"http.POST": [EXAMPLE], "http.GET": [EXAMPLE]}, everywhere=False)
    context = wrap(lambda: value)
    obj = ExampleAccessControlledModel(name="x", rbac_context="A")

    assert not is_array(context)
    for contexts in (
        access.as_contexts(context),
        access.body_contexts({"rbac_context": context}),
        access.call_contexts_from(lambda body: context, {}),
        access.contexts_of_each(lambda item: context)([{}]),
        access.usable_contexts(context),
    ):
        (given,) = contexts
        assert given is context
    assert not access.may_request(_request(user), POST, [context])
    assert not access.may_act_on(
        _request(user), Permission("http.GET", EXAMPLE), obj, context
    )


@pytest.mark.django_db
@pytest.mark.parametrize(
    "wrap",
    [
        pytest.param(lambda read: lazy(read, str)(), id="lazy-str"),
        pytest.param(SimpleLazyObject, id="SimpleLazyObject"),
    ],
)
def test_an_update_does_not_compare_an_rbac_context_that_is_not_a_str(user, wrap):
    # An rbac_context that is not a column (here an attribute; e.g. a
    # property): one that is not a str is taken as moved (checked), never
    # compared, so never evaluated.
    from types import SimpleNamespace

    from .models import ExampleTaggedContextsModel

    calls, rechecked = [], []
    instance = ExampleTaggedContextsModel.objects.create()
    instance.rbac_context = wrap(_counted(calls, "A"))
    check = access.SaveCheck(
        SimpleNamespace(user=user, method="PATCH"),
        written_contexts=lambda obj: [],
        recheck=lambda obj, column: rechecked.append(column),
        persisted=lambda saved, db: saved,
    )

    check.update(instance, lambda: instance, db="default")

    assert calls == []
    assert rechecked == [instance.rbac_context]


class SameAsAny(str):
    """A str subclass equal (and not unequal) to any value."""

    def __eq__(self, other):
        return True

    def __ne__(self, other):
        return False

    __hash__ = str.__hash__


@pytest.mark.django_db
def test_an_update_tells_a_moved_str_rbac_context_by_its_characters(user):
    from types import SimpleNamespace

    from .models import ExampleTaggedContextsModel

    rechecked = []
    instance = ExampleTaggedContextsModel.objects.create()
    instance.rbac_context = "A"
    check = access.SaveCheck(
        SimpleNamespace(user=user, method="PATCH"),
        written_contexts=lambda obj: [],
        recheck=lambda obj, column: rechecked.append(column),
        persisted=lambda saved, db: saved,
    )

    # Its own == and != say it is "A" still; its characters say it moved.
    moved = SameAsAny("B")

    def save():
        instance.rbac_context = moved
        return instance

    check.update(instance, lambda: instance, db="default")
    check.update(instance, save, db="default")

    assert rechecked[0] is None and rechecked[1] is moved


@pytest.mark.django_db
@pytest.mark.parametrize("written", [True, False], ids=["written", "not-written"])
def test_the_request_check_reads_the_contexts_once(user, written, monkeypatch):
    # Not once to tell a reserved one and again to look each up.
    grant(user, {"http.POST": [EXAMPLE]}, "Z")
    flattened = access._flattened
    read = []

    def counted(contexts):
        for context in flattened(contexts):
            read.append(context)
            yield context

    monkeypatch.setattr(access, "_flattened", counted)

    with pytest.raises(access.AccessDenied):
        access.authorize_request(
            _request(user), POST, [[0] * 100], {}, list_request=False, written=written
        )

    assert len(read) == 100


def _may_request(request, contexts, list_request):
    return access.may_request(
        request, POST, contexts, {}, allow_undetermined=list_request
    )


def _authorize_request(request, contexts, list_request):
    try:
        access.authorize_request(request, POST, contexts, {}, list_request=list_request)
    except access.AccessDenied:
        return False
    return True


@pytest.mark.django_db
@pytest.mark.parametrize(
    "check",
    [
        pytest.param(_may_request, id="may_request"),
        pytest.param(_authorize_request, id="authorize_request"),
    ],
)
@pytest.mark.parametrize("list_request", [False, True], ids=["detail", "list"])
@pytest.mark.parametrize("everywhere", [False, True], ids=["in-names", "everywhere"])
def test_the_request_check_decides_names_of_no_context_once(
    user, check, list_request, everywhere, monkeypatch
):
    # Each is reached by a grant in every context only, so one decides all.
    from scoped_rbac.policy import RootPolicy

    granted(user, {"http.POST": [EXAMPLE]}, everywhere)
    looked_up = []
    for method in ("should_allow", "evaluate"):
        original = getattr(RootPolicy, method)

        def counted(self, permission, context, *args, original=original, **kwargs):
            looked_up.append(context)
            return original(self, permission, context, *args, **kwargs)

        monkeypatch.setattr(RootPolicy, method, counted)
    contexts = [0, b"A", UserString("A"), 1.5, "B"] * 20

    allowed = check(_request(user), contexts, list_request)

    assert allowed is everywhere
    # (should_allow asks evaluate: count the values, not the calls.)
    unnamed = {id(c) for c in looked_up if isinstance(c, access._Unnamed)}
    assert len(unnamed) == 1
    assert ("B" in looked_up) is not everywhere


def test_a_type_made_again_and_again_is_logged_once(caplog):
    # lazy() makes a class (__proxy__) each time it is called, as code of your
    # own calling it per request would: one name, logged once.
    with caplog.at_level(logging.WARNING, logger="scoped_rbac.access"):
        for _ in range(20):
            access.context_name(lazy(lambda: "A", str)())

    assert len(_warnings(caplog)) == 1


def test_types_of_one_name_in_two_modules_are_logged_twice(caplog):
    first = type("Context", (), {"__module__": "one"})
    second = type("Context", (), {"__module__": "two"})

    with caplog.at_level(logging.WARNING, logger="scoped_rbac.access"):
        for kind in (first, second, first, second):
            access.context_name(kind())

    assert [r.args[:2] for r in _warnings(caplog)] == [
        ("one", "Context"),
        ("two", "Context"),
    ]


# Each value of a repeated rbac_context is checked as the object written there
# (#56): a condition reads that value as its rbac_context, not the list.

NOT_SECRET = {"condition": "rbac_context != 'secret'"}


@pytest.mark.django_db
@pytest.mark.parametrize(
    "column, allowed",
    [
        pytest.param("secret", False, id="secret"),
        pytest.param("public", True, id="public"),
        pytest.param(["secret"], False, id="list-of-secret"),
        pytest.param(["secret", "secret"], False, id="secret-twice"),
        pytest.param(["public", "secret"], False, id="public-and-secret"),
        pytest.param(["secret", "public"], False, id="secret-and-public"),
        pytest.param(["public", "other"], True, id="public-and-other"),
    ],
)
def test_a_condition_reads_each_value_of_the_column_as_its_own(user, column, allowed):
    grant(user, {"http.POST": {EXAMPLE: NOT_SECRET}}, "*")
    resource = {"rbac_context": column, "name": "x"}

    def authorize():
        access.authorize_request(
            _request(user),
            POST,
            access.body_contexts(resource),
            resource,
            list_request=False,
        )

    if allowed:
        authorize()
    else:
        with pytest.raises(access.AccessDenied):
            authorize()
    assert resource == {"rbac_context": column, "name": "x"}  # not changed


@pytest.mark.django_db
@pytest.mark.parametrize(
    "name, allowed", [pytest.param("y", True), pytest.param("x", False)]
)
def test_a_condition_on_another_field_reads_it_for_each_value(user, name, allowed):
    grant(user, {"http.POST": {EXAMPLE: {"condition": "name != 'x'"}}}, "A", "B")
    resource = {"rbac_context": ["A", "B"], "name": name}

    def authorize():
        access.authorize_request(
            _request(user), POST, ["A", "B"], resource, list_request=False
        )

    if allowed:
        authorize()
    else:
        with pytest.raises(access.AccessDenied):
            authorize()


def test_a_plain_requests_form_is_the_one_refused():
    # A plain HttpRequest keeps its form in POST (a WSGIRequest in _post).
    from django.http import HttpRequest, QueryDict
    from ninja.errors import ValidationError

    from scoped_rbac.ninja.blocks import RbacBodyParser

    request = HttpRequest()
    request.POST = QueryDict("name=x&name=y")

    with pytest.raises(ValidationError):
        RbacBodyParser().parse_querydict(request.POST, [], request)
    assert RbacBodyParser().parse_querydict(request.POST, ["name"], request) == {
        "name": ["x", "y"]
    }


# The check of each value of a list rbac_context costs linear time without
# conditions (no copy of the body per value) and for repeated values (each
# distinct one is checked once).


def _big_body(values, k):
    body = {f"k{i}": 0 for i in range(k)}
    body["rbac_context"] = values
    return body


@pytest.mark.django_db
@pytest.mark.parametrize(
    "values, grant_in",
    [
        pytest.param(["A"] * 100_000, "A", id="one-value-repeated"),
        pytest.param([f"A{i}" for i in range(100_000)], "*", id="distinct-values"),
        pytest.param([0] * 100_000, "*", id="a-number-repeated"),
    ],
)
def test_each_value_of_a_large_column_is_checked_in_linear_time(user, values, grant_in):
    # A copy of the 100 000 fields per value, as quadratic, takes about 30 s
    # of CPU; linear, well under a second.
    grant(user, {"http.POST": [EXAMPLE]}, grant_in)
    body = _big_body(values, 100_000)

    with deadline(10, cpu=True):
        access.authorize_request(
            _request(user), POST, list(values), body, list_request=False
        )


# A condition reads each value of a list rbac_context as its rbac_context, in
# the check that one context allows the request as in the check of every
# value: a positive condition passes a list of values it allows.


@pytest.mark.django_db
@pytest.mark.parametrize(
    "condition",
    [
        pytest.param("rbac_context == 'A'", id="equal"),
        pytest.param("rbac_context in ['A', 'B']", id="in"),
        pytest.param("rbac_context.startsWith('A')", id="startsWith"),
    ],
)
@pytest.mark.parametrize(
    "column, allowed",
    [
        pytest.param(["A"], True, id="A"),
        pytest.param(["A", "A"], True, id="A-twice"),
        pytest.param(["A", "C"], False, id="A-and-C"),
        pytest.param("A", True, id="A-not-listed"),
    ],
)
def test_a_positive_condition_reads_each_value_of_the_column(
    user, condition, column, allowed
):
    grant(user, {"http.POST": {EXAMPLE: {"condition": condition}}}, "*")
    resource = {"rbac_context": column, "name": "x"}

    def authorize():
        access.authorize_request(
            _request(user),
            POST,
            access.body_contexts(resource),
            resource,
            list_request=False,
        )

    if allowed:
        authorize()
    else:
        with pytest.raises(access.AccessDenied):
            authorize()


@pytest.mark.django_db
@pytest.mark.parametrize(
    "condition, allowed",
    [
        pytest.param("rbac_context == ['A']", True, id="reading-the-list"),
        pytest.param("rbac_context == 'A'", False, id="reading-a-value"),
    ],
)
def test_a_context_named_elsewhere_reads_the_whole_body(user, condition, allowed):
    # A contexts_from of your own naming "Z" (not a value of the column): the
    # request is checked in Z with the body as it is (its list rbac_context);
    # the column's value "A" is checked as its own object.
    grant(user, {"http.POST": {EXAMPLE: {"condition": "rbac_context == 'A'"}}}, "A")
    grant(user, {"http.POST": {EXAMPLE: {"condition": condition}}}, "Z")
    resource = {"rbac_context": ["A"], "name": "x"}

    def authorize():
        access.authorize_request(
            _request(user), POST, ["Z"], resource, list_request=False
        )

    if allowed:
        authorize()
    else:
        with pytest.raises(access.AccessDenied):
            authorize()


# A list rbac_context holds contexts, each a str: an array or object in it
# names none, and is refused (400, naming the field) before any grant.

NOT_A_CONTEXT = "A context is a string, not an array or object."


def _authorize_column(user, column, contexts=None, written=True, list_request=False):
    resource = {"rbac_context": column, "name": "x"}
    if contexts is None:
        contexts = access.body_contexts(resource)
    access.authorize_request(
        _request(user),
        POST,
        contexts,
        resource,
        list_request=list_request,
        written=written,
    )


@pytest.mark.django_db
@pytest.mark.parametrize(
    "column",
    [
        pytest.param([["A"]], id="array-of-A"),
        pytest.param([{"a": 1}], id="object"),
        pytest.param(["A", ["B"]], id="A-and-array-of-B"),
        pytest.param([("A",)], id="tuple"),
        pytest.param([Contexts(["A"])], id="sequence-of-your-own"),
        pytest.param([[]], id="empty-array"),
    ],
)
def test_an_array_or_object_in_a_list_column_is_refused(user, column):
    grant(user, {"http.POST": [EXAMPLE]}, "*")

    with pytest.raises(access.AccessError) as refused:
        _authorize_column(user, column)

    assert refused.value.code == "invalid"
    assert refused.value.message == NOT_A_CONTEXT
    assert getattr(refused.value, "field", None) == "rbac_context"


@pytest.mark.django_db
@pytest.mark.parametrize("everywhere", [False, True], ids=["in-names", "everywhere"])
@pytest.mark.parametrize(
    "column",
    [
        pytest.param([5], id="int"),
        pytest.param([None], id="null"),
        pytest.param([True], id="bool"),
        pytest.param([1.5], id="float"),
    ],
)
def test_a_scalar_in_a_list_column_still_names_no_context(user, column, everywhere):
    granted(user, {"http.POST": [EXAMPLE]}, everywhere)

    if everywhere:
        _authorize_column(user, column)
    else:
        with pytest.raises(access.AccessDenied):
            _authorize_column(user, column)


@pytest.mark.django_db
@pytest.mark.parametrize(
    "column",
    [
        pytest.param([["A"]] * 50_000, id="arrays-of-A"),
        pytest.param([list(range(50_000))], id="one-array-of-numbers"),
    ],
)
def test_arrays_in_a_large_column_are_refused_in_linear_time(user, column):
    grant(user, {"http.POST": {EXAMPLE: NOT_SECRET}}, "A", "*")
    resource = {f"k{i}": 0 for i in range(50_000)}
    resource["rbac_context"] = column

    with deadline(5, cpu=True), pytest.raises(access.AccessError) as refused:
        access.authorize_request(
            _request(user),
            POST,
            access.body_contexts(resource),
            resource,
            list_request=False,
        )

    assert refused.value.code == "invalid"


@pytest.mark.django_db
@pytest.mark.parametrize(
    "column",
    [
        pytest.param([0.0, -0.0], id="zero-first"),
        pytest.param([-0.0, 0.0], id="minus-zero-first"),
    ],
)
def test_minus_zero_is_checked_apart_from_zero(user, column):
    # CEL tells them apart: string(-0.0) is "-0".
    grant(
        user,
        {"http.POST": {EXAMPLE: {"condition": "string(rbac_context) != '-0'"}}},
        "*",
    )

    with pytest.raises(access.AccessDenied):
        _authorize_column(user, column)


class OwnStr(str):
    """A str subclass, which CEL cannot read as given."""


@pytest.mark.django_db
@pytest.mark.parametrize(
    "column",
    [
        pytest.param(["A", OwnStr("A")], id="str-first"),
        pytest.param([OwnStr("A"), "A"], id="str-subclass-first"),
        pytest.param([OwnStr("A")], id="str-subclass-alone"),
    ],
)
def test_a_str_subclass_in_a_list_column_is_read_as_its_characters(user, column):
    grant(user, {"http.POST": {EXAMPLE: {"condition": "rbac_context == 'A'"}}}, "*")

    _authorize_column(user, column)


@pytest.mark.django_db
@pytest.mark.parametrize(
    "value", [pytest.param(None, id="null"), pytest.param(5, id="int")]
)
def test_a_context_that_is_not_a_str_is_checked_with_the_whole_body(user, value):
    # Named by the contexts given (the very objects of the column): it is a
    # value of no str name, so the check that one context allows the request
    # reads the body as it is, its list rbac_context.
    condition = f"rbac_context == {'null' if value is None else value}"
    grant(user, {"http.POST": {EXAMPLE: {"condition": condition}}}, "*")

    with pytest.raises(access.AccessDenied):
        _authorize_column(user, [value], contexts=[value])


@pytest.mark.django_db
@pytest.mark.parametrize(
    "column",
    [
        pytest.param(["__SOME_CONTEXT__"], id="list-of-some-context"),
        pytest.param(["A", "__x"], id="A-and-prefixed"),
        pytest.param(["*"], id="list-of-any-context"),
        pytest.param("__SOME_CONTEXT__", id="some-context"),
        pytest.param("\u200b__x", id="prefixed-after-an-invisible-character"),
    ],
)
def test_a_reserved_column_is_refused_whatever_contexts_from_names(user, column):
    # A contexts_from of your own naming "Z" only: the column it leaves out
    # is refused all the same when it is reserved.
    grant(user, {"http.POST": [EXAMPLE]}, "Z", "*")

    with pytest.raises(access.ReservedContext):
        _authorize_column(user, column, contexts=["Z"])
    # A write whose contexts_from says it writes none (written=False, the body
    # as the resource) is refused too: the body's column is what it writes.
    with pytest.raises(access.ReservedContext):
        _authorize_column(user, column, contexts=[""], written=False)


@pytest.mark.django_db
def test_a_lazy_value_in_the_column_that_raises_is_not_evaluated(user):
    # (Evaluated, it would raise: a 500.)
    def raising():
        raise RuntimeError("the lazy function is called")

    grant(user, {"http.POST": [EXAMPLE]}, "*")
    resource = {"rbac_context": ["A", SimpleLazyObject(raising)]}

    access.authorize_request(_request(user), POST, ["A"], resource, list_request=False)


@pytest.mark.django_db
@pytest.mark.parametrize(
    "column",
    [
        pytest.param("__SOME_CONTEXT__", id="some-context"),
        pytest.param(["__x"], id="list-of-prefixed"),
    ],
)
def test_a_reserved_column_of_a_write_writing_no_context_is_refused(user, column):
    # A contexts_from returning None: the POST is checked in "" with the body
    # (access.request_contexts), and the body's reserved column refused.
    grant(user, {"http.POST": [EXAMPLE]}, "", "*")
    body = {"name": "x", "rbac_context": column}
    contexts, resource, written = access.request_contexts(
        "POST", body, None, put_keeps_context=False
    )

    assert not written
    with pytest.raises(access.ReservedContext):
        access.authorize_request(
            _request(user),
            POST,
            contexts,
            resource,
            list_request=False,
            written=written,
        )


@pytest.mark.django_db
@pytest.mark.parametrize(
    "column", [pytest.param("B", id="column-B"), pytest.param(["B"], id="list-of-B")]
)
def test_a_context_named_again_and_again_is_checked_once(user, column):
    # A contexts_from naming "A" again and again, and a condition reading 5000
    # projects (CEL's comprehension budget is 10 000): evaluated once per
    # name, it would cost about 12 s of CPU; once per distinct name, a few ms.
    grant(
        user,
        {"http.POST": {EXAMPLE: {"condition": "projects.exists(p, p == 'zzz')"}}},
        "A",
    )
    grant(user, {"http.POST": [EXAMPLE]}, "B")
    resource = {"rbac_context": column, "projects": ["A"] * 5000}

    with deadline(4, cpu=True), pytest.raises(access.AccessDenied):
        access.authorize_request(
            _request(user), POST, ["A"] * 20_000, resource, list_request=False
        )
