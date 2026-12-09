"""Contexts, errors and engine, the pure parts of ``access``."""

from scoped_rbac import contexts, engine
from scoped_rbac.policy import Permission, policy_from_json
from scoped_rbac.rbac_contexts import SOME_CONTEXT


class Lazy:
    """A stand-in for a front end's lazy type, one that is iterable."""

    def __iter__(self):
        yield "a"
        yield "b"


def test_registered_lazy_type_is_one_context(monkeypatch):
    monkeypatch.setattr(contexts, "LAZY_TYPES", ())
    value = Lazy()
    assert contexts.as_contexts(value) == ["a", "b"]  # control: iterated
    contexts.register_lazy_types(Lazy)
    result = contexts.as_contexts(value)
    assert result == [value] and result[0] is value


def test_unnamed_context_logged_once_on_access_logger(caplog):
    contexts._LOGGED_TYPES.clear()
    with caplog.at_level("WARNING", logger="scoped_rbac.access"):
        contexts.context_name(1)
        contexts.context_name(2)
    assert [r.name for r in caplog.records] == ["scoped_rbac.access"]


def test_build_policy_grants_in_some_context():
    root = engine.build_policy([], [(policy_from_json({"A": {"T": True}}), "C")])
    assert root.should_allow(Permission("A", "T"), SOME_CONTEXT)
