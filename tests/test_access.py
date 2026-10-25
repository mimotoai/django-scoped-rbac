import subprocess
import sys
from types import SimpleNamespace

import pytest

from scoped_rbac import access
from scoped_rbac.policy import Permission

from .helpers import EXAMPLE, grant
from .models import ExampleAccessControlledModel


@pytest.fixture
def superuser(django_user_model):
    # Shadows safetydance_django's `superuser` wrapper fixture in this module.
    return django_user_model.objects.create_superuser("root", "root@example.com", "pw")


def request_for(user, method="GET"):
    return SimpleNamespace(user=user, method=method)


def test_access_imports_without_rest_framework():
    code = (
        "import sys; sys.modules['rest_framework'] = None\n"
        "import django; from django.conf import settings\n"
        "settings.configure(INSTALLED_APPS=['django.contrib.auth',"
        "'django.contrib.contenttypes','scoped_rbac'])\n"
        "django.setup(); import scoped_rbac.access"
    )
    result = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True
    )
    assert result.returncode == 0, result.stderr


def test_action_iri_for_maps_head_to_get():
    assert access.action_iri_for("HEAD") == "http.GET"
    assert access.action_iri_for("PATCH") == "http.PATCH"


@pytest.mark.django_db
def test_may_act_on_any_one_context(user):
    grant(user, {"http.GET": [EXAMPLE]}, "A")
    obj = ExampleAccessControlledModel.objects.create(name="x", rbac_context="B")
    perm = Permission("http.GET", EXAMPLE)
    assert access.may_act_on(request_for(user), perm, obj, ["B", "A"])
    assert not access.may_act_on(request_for(user), perm, obj, ["B"])


@pytest.mark.django_db
def test_may_act_on_no_contexts_is_superuser_only(user, superuser):
    obj = ExampleAccessControlledModel.objects.create(name="x")
    perm = Permission("http.GET", EXAMPLE)
    assert not access.may_act_on(request_for(user), perm, obj, [])
    assert access.may_act_on(request_for(superuser), perm, obj, [])


@pytest.mark.django_db
def test_filter_authorized_matches_rbac_filter_today(user):
    for context in ("ctx1", "ctx2"):
        ExampleAccessControlledModel.objects.create(name=context, rbac_context=context)
    grant(user, {"http.GET": [f"{EXAMPLE}/list"]}, "ctx1")
    queryset = access.filter_authorized(
        ExampleAccessControlledModel.objects.all(),
        access.policy_for(request_for(user)),
        Permission("http.GET", f"{EXAMPLE}/list"),
    )
    assert [o.rbac_context for o in queryset] == ["ctx1"]


def test_errors_carry_codes():
    assert access.ReservedContext().code == "reserved_rbac_context"
    assert (
        access.PrimaryKeyChanged().message
        == "The primary key cannot be changed by an update."
    )
    assert access.AccessDenied("no").message == "no"
