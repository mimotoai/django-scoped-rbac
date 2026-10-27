from django.apps import AppConfig
from django.core import checks


class ScopedRbacConfig(AppConfig):
    name = "scoped_rbac"
    default_auto_field = "django.db.models.AutoField"

    def ready(self):
        from . import checks as scoped_rbac_checks

        checks.register(scoped_rbac_checks.check_schemas_registered)
        checks.register(scoped_rbac_checks.check_semantic_urls_mounted)
        checks.register(scoped_rbac_checks.check_conditional_list_max_rows)
