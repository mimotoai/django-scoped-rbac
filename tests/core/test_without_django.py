"""The core-only job (CI ``test-core``) runs ``tests/core`` with Django absent."""

import importlib.util
import os

import pytest


@pytest.mark.skipif(not os.environ.get("SCOPED_RBAC_CORE_ONLY"), reason="core-only job")
def test_django_is_not_installed():
    assert importlib.util.find_spec("django") is None


def test_errors_and_registry_import_without_django():
    import scoped_rbac.errors
    import scoped_rbac.registry

    assert scoped_rbac.errors.AccessError
    assert scoped_rbac.registry
