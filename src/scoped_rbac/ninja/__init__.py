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
    SCOPED_RBAC_ERROR,
    DRFStyleJSONRenderer,
    RbacBodyParser,
    auth_challenge,
    authorize_write,
    authorized_list,
    checked_list,
    default_contexts_from,
    detail_iri,
    field_error,
    install_error_handlers,
    item_check,
    list_check,
    rbac_load,
    request_content,
    request_json,
    resolve_user,
    save_checked,
    validation_error,
)
from .crud import crud_router, partial_schema, validate_body

__all__ = [
    "SCOPED_RBAC_ERROR",
    "DRFStyleJSONRenderer",
    "RbacBodyParser",
    "auth_challenge",
    "authorize_write",
    "authorized_list",
    "checked_list",
    "crud_router",
    "default_contexts_from",
    "detail_iri",
    "field_error",
    "install_error_handlers",
    "item_check",
    "list_check",
    "partial_schema",
    "rbac_load",
    "request_content",
    "request_json",
    "resolve_user",
    "save_checked",
    "validate_body",
    "validation_error",
]
