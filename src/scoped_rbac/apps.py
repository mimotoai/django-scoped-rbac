from importlib.metadata import PackageNotFoundError, version
from importlib.util import find_spec

from django.apps import AppConfig
from django.core import checks


def _module_found(name: str) -> bool:
    """Whether the top-level module `name` can be found, without importing it. A
    finder that refuses it with ``ImportError`` (as test harnesses block a
    package) counts as not found, as an ``import`` would fail."""
    try:
        return find_spec(name) is not None
    except ImportError:
        return False


def _django_ninja_installed() -> bool:
    """Whether django-ninja is installed. The distribution is looked up, not the
    ``ninja`` module alone: the unrelated PyPI ``ninja`` build tool installs a
    module of that name too, and probing a submodule would import the package.
    The module must also be importable (it is not blocked or removed)."""
    if not _module_found("ninja"):
        return False
    try:
        version("django-ninja")
    except PackageNotFoundError:
        return False
    return True


class ScopedRbacConfig(AppConfig):
    name = "scoped_rbac"
    default_auto_field = "django.db.models.AutoField"

    def ready(self):
        # Importing conf makes settings.SCOPED_RBAC the configuration that
        # scoped_rbac.config serves, and configuration errors ImproperlyConfigured.
        from . import checks as scoped_rbac_checks
        from . import conf  # noqa: F401

        checks.register(scoped_rbac_checks.check_schemas_registered)
        checks.register(scoped_rbac_checks.check_semantic_urls_mounted)
        checks.register(scoped_rbac_checks.check_conditional_list_max_rows)
        # Each front end's Role IRI builder, DRF first (the order in which
        # iris.role_iri asks them), so a process that never imported a front end's
        # module still gets role IRIs for the requests that front end serves. The
        # ninja builder imports nothing of ninja until it serves a request. A front
        # end that is not installed is skipped; DRF's, if installed, must import.
        has_drf = _module_found("rest_framework")
        if has_drf:
            from .serializers import register_role_iri_builder as register_drf

            register_drf()
        if _django_ninja_installed():
            from .ninja_iri import register_role_iri_builder as register_ninja

            register_ninja()
        if not has_drf:
            return
        # Registers scrudful's DRF URL checks (scrudful.E001-E007, W001: the
        # hsr_urls() include among them), which run only once
        # scrudful.rest_framework is imported, before the checks start.
        import scrudful.rest_framework  # noqa: F401
