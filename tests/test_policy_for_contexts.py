"""``permissions.policy_for`` with roles assigned through the ORM."""

import pytest

from scoped_rbac.rbac_contexts import SOME_CONTEXT

from .core.test_policy_contexts import GET_THING


@pytest.mark.django_db
def test_get_contexts_for_a_condition_role_assigned_in_any_context(user, rf):
    """A role that is only a top-level condition, assigned in "*" (possible through
    the ORM, not the API), does not leave lists unfiltered."""
    from scoped_rbac.permissions import policy_for

    from .helpers import assign, make_role

    assign(user, make_role({"condition": "owner == 'me'"}), "*")
    assign(user, make_role({"GET": ["Thing"]}), "c1")
    request = rf.get("/")
    request.user = user

    assert set(policy_for(request).get_contexts_for(GET_THING)) == {"c1", SOME_CONTEXT}
