from importlib.util import find_spec

from django.apps import AppConfig
from django.core import checks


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
        # iris.role_iri asks them), so a process that imports neither front end's
        # module (Celery, a management command) still writes a role's IRI. A front
        # end that is not installed is skipped; one that is installed but fails to
        # import is an error.
        if find_spec("rest_framework") is not None:
            from .serializers import register_role_iri_builder as register_drf

            register_drf()
        if find_spec("ninja") is not None:
            from .ninja.role_iri import register_role_iri_builder as register_ninja

            register_ninja()
        if find_spec("rest_framework") is None:
            return
        # Registers scrudful's DRF URL checks (scrudful.E001-E007, W001: the
        # hsr_urls() include among them), which run only once
        # scrudful.rest_framework is imported, before the checks start.
        import scrudful.rest_framework  # noqa: F401
