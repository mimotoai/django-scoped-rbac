"""Sequences of your own the #55 tests read contexts from."""

import enum
from collections import UserString
from collections.abc import Sequence

from scoped_rbac import access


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


class Ctx(str, enum.Enum):  # noqa: UP042 (a str and Enum, not a StrEnum)
    A = "A"


class Impostor(str):
    """A str subclass that hashes and compares as another name."""

    def __hash__(self):
        return hash("__SOME_CONTEXT__")

    def __eq__(self, other):
        return True


class ImpostorUserString(UserString):
    """A UserString whose str is a str subclass."""

    def __str__(self):
        return Impostor(self.data)
