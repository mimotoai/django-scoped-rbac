"""
The django-ninja front end of scoped-rbac: building blocks over the framework-neutral
access core (:mod:`scoped_rbac.access`) for ``scrudful.ninja`` operations. They
follow the order of checks the DRF classes follow, so both front ends answer the
same request the same way. It does not need Django REST framework.
"""

try:
    import ninja  # noqa: F401
except ImportError as exc:
    raise ImportError(
        "scoped_rbac.ninja needs django-ninja: pip install 'django-scoped-rbac[ninja]'"
    ) from exc

from .blocks import (
    authorize_write,
    authorized_list,
    default_contexts_from,
    install_error_handlers,
    rbac_load,
    request_content,
    resolve_user,
    save_checked,
)

__all__ = [
    "authorize_write",
    "authorized_list",
    "default_contexts_from",
    "install_error_handlers",
    "rbac_load",
    "request_content",
    "resolve_user",
    "save_checked",
]
