"""Fixtures of the core tests: the engine configured through
:mod:`scoped_rbac.config`, with or without Django."""

import pytest

from scoped_rbac import config
from tests.conformance.operators import OPERATORS


@pytest.fixture(autouse=True)
def conformance_operators():
    """Each core test sees the conformance operators, configured through
    ``config`` (not Django's settings), and leaves nothing configured."""
    config.configure({"OPERATORS": OPERATORS})
    yield
    config.reset()


@pytest.fixture
def core_config():
    """``core_config(*sources)`` configures the engine with `sources` (the forms
    of ``SCOPED_RBAC``) and returns the :class:`config.Settings`; reset after
    the test."""

    def configure(*sources):
        return config.configure(list(sources))

    yield configure
    config.reset()
