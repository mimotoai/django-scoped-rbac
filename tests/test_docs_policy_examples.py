"""The requester examples of docs/policies.rst grant what their text says (#75)."""

import ast
import pathlib
import re

import pytest
from django.test import RequestFactory

from scoped_rbac import iris
from scoped_rbac.access import policy_for
from scoped_rbac.policy import Permission

from .helpers import grant

pytestmark = pytest.mark.django_db

DOC = pathlib.Path(__file__).parent.parent / "docs" / "policies.rst"
MARKED = re.compile(r"^   (?P<literal>.+?)\s+# a grant condition$", re.MULTILINE)


def requester_examples():
    """Each example of the page marked ``# a grant condition``, as written."""
    found = [ast.literal_eval(m["literal"]) for m in MARKED.finditer(DOC.read_text())]
    assert found, "no example marked '# a grant condition' on the page"
    return found


def may(user, example, owner):
    grant(user, example, "ctx")
    request = RequestFactory().get("/")
    request.user = user
    # The condition compares the owner member with the requester's IRI.
    return policy_for(request).should_allow(
        Permission("http.PUT", "app.Thing"), "ctx", {"owner": owner}
    )


@pytest.mark.parametrize("example", requester_examples(), ids=str)
def test_the_requester_example_grants_the_owner_alone(example, user, django_user_model):
    request = RequestFactory().get("/")
    mine = iris.user_iri(request, user)
    other = iris.user_iri(request, django_user_model.objects.create(username="other"))
    assert may(user, example, mine) is True
    assert may(user, example, other) is False
