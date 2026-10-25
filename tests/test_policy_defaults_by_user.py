"""Each settings default applies to its kind of user only."""

import pytest
from django.contrib.auth.models import AnonymousUser
from django.test import RequestFactory

from scoped_rbac.permissions import policy_for
from scoped_rbac.policy import Permission
from scoped_rbac.rbac_contexts import SOME_CONTEXT

from .test_role_merging import overridden_defaults

GRANTS = {
    "POLICY_FOR_UNAUTHENTICATED": Permission("GET", "for.anonymous"),
    "POLICY_FOR_AUTHENTICATED": Permission("GET", "for.authenticated"),
    "POLICY_FOR_STAFF": Permission("GET", "for.staff"),
}


def policy_of(user):
    request = RequestFactory().get("/")
    request.user = user
    return policy_for(request)


@pytest.mark.django_db
def test_each_default_applies_to_its_users_only(monkeypatch, django_user_model):
    defaults = overridden_defaults(
        monkeypatch,
        **{key: {"c": {p.action: [p.resource_type]}} for key, p in GRANTS.items()},
    )
    next(defaults)
    try:
        users = {
            "anonymous": AnonymousUser(),
            "plain": django_user_model.objects.create(username="plain"),
            "staff": django_user_model.objects.create(username="staff", is_staff=True),
        }
        expected = {
            "anonymous": {"POLICY_FOR_UNAUTHENTICATED"},
            "plain": {"POLICY_FOR_AUTHENTICATED"},
            "staff": {"POLICY_FOR_AUTHENTICATED", "POLICY_FOR_STAFF"},
        }
        for kind, user in users.items():
            policy = policy_of(user)
            for context in ("c", SOME_CONTEXT):
                granted = {
                    k for k, p in GRANTS.items() if policy.should_allow(p, context)
                }
                assert granted == expected[kind], (kind, context)
    finally:
        next(defaults, None)
