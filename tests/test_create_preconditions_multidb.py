"""
A conditional create (#62) locks and reads its collection on the model's write
database, the one its save goes to, on both front ends: here the worked
example's model lives on "other" (the grants on "default"), and the DRF viewset
has no class ``queryset`` (only ``get_queryset``).
"""

import pytest
from django.urls import include, path
from rest_framework.routers import DefaultRouter

from scoped_rbac.models import CollectionLock

from . import urls as test_urls
from . import worked_example
from .helpers import EXAMPLE, grant, installed_routers
from .models import ExampleAccessControlledModel
from .semantic.exchanges import call

pytestmark = [
    pytest.mark.urls(__name__),
    pytest.mark.django_db(databases=["default", "other"]),
]

LABEL = ExampleAccessControlledModel._meta.label_lower


class OnlyGetQuerysetViewSet(worked_example.WorkedExampleViewSet):
    queryset = None

    def get_queryset(self):
        return ExampleAccessControlledModel.objects.order_by("pk")


drf_router = DefaultRouter()
drf_router.register("examples", OnlyGetQuerysetViewSet, basename="only-get-queryset")

urlpatterns = [
    path("drf/example/only-get/", include(drf_router.urls)),
    *test_urls.urlpatterns,
]

PATHS = {
    "drf": ("drf", "example/only-get/examples/"),
    "ninja": ("ninja", "example/example-access-controlled-models/"),
}


class ExamplesOnOther:
    """The worked example's model (reads and writes) on "other"."""

    def db_for_read(self, model, **hints):
        return "other" if model is ExampleAccessControlledModel else None

    db_for_write = db_for_read

    def allow_relation(self, obj1, obj2, **hints):
        return True


@pytest.fixture
def examples_on_other():
    yield from installed_routers(ExamplesOnOther())


@pytest.mark.parametrize("front_end", ["drf", "ninja"])
def test_a_conditional_create_locks_and_reads_the_write_database(
    front_end, user, examples_on_other
):
    grant(
        user, {m: [EXAMPLE, f"{EXAMPLE}/list"] for m in ("http.GET", "http.POST")}, "A"
    )
    ExampleAccessControlledModel.objects.create(name="a", rbac_context="A")
    mount, list_path = PATHS[front_end]
    listed = call(mount, user, "GET", list_path)
    assert listed.status == 200, listed

    created = call(
        mount,
        user,
        "POST",
        list_path,
        json={"rbac_context": "A", "name": "b"},
        headers={"If-Match": listed.headers["ETag"]},
    )

    assert created.status == 201, created
    assert ExampleAccessControlledModel.objects.using("other").count() == 2
    assert list(
        CollectionLock.objects.using("other").values_list("label", "holds")
    ) == [(LABEL, 1)]
    assert not CollectionLock.objects.using("default").exists()
