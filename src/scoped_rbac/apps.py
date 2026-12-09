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
        try:
            import rest_framework  # noqa: F401
        except ImportError:
            return
        # Registers scrudful's DRF URL checks (scrudful.E001-E007, W001: the
        # hsr_urls() include among them), which run only once
        # scrudful.rest_framework is imported, before the checks start.
        import scrudful.rest_framework  # noqa: F401
