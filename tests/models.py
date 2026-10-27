import uuid
from functools import cached_property

from django.db import models

from scoped_rbac.models import AccessControlledModel
from scoped_rbac.registry import ResourceType


class ScopedRbacTestModel(models.Model):
    """Mixin class for models used in testing."""

    class Meta:
        app_label = "tests"
        abstract = True


class ExampleAccessControlledModel(ScopedRbacTestModel, AccessControlledModel):
    class Meta:
        get_latest_by = "updated_at"

    name = models.CharField(max_length=128)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    parent_context = models.ForeignKey("self", null=True, on_delete=models.CASCADE)

    resource_type = ResourceType(
        "rbac.ExampleAccessControlledModel",
        "ExampleAccessControlledModel",
        "An example AccessControlledModel for testing and demonstration purposes.",
    )

    def to_cel(self):
        """The fields CEL conditions in the tests read."""
        return {"name": self.name}


class ExampleWithMultipleContexts(ScopedRbacTestModel, models.Model):
    resource_type = ResourceType(
        "rbac.ExampleWithMultipleContexts",
        "ExampleWithMultipleContexts",
        "An example model with multiple contexts for test purposes",
    )

    context_1 = models.CharField(max_length=128, blank=True)
    context_2 = models.CharField(max_length=128, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    @property
    def rbac_contexts(self):
        return [self.context_1, self.context_2]

    def to_cel(self):
        """The fields conditions read."""
        return {"context_1": self.context_1, "context_2": self.context_2}


class ExampleFolder(ScopedRbacTestModel, models.Model):
    """Holds the context for `ExampleDerivedContextModel`; not access controlled."""

    ctx = models.CharField(max_length=128, blank=True)


class ExampleDerivedContextModel(ScopedRbacTestModel, AccessControlledModel):
    """An access-controlled model whose `rbac_context` is derived in `save()`."""

    name = models.CharField(max_length=128, blank=True)
    folder = models.ForeignKey(ExampleFolder, on_delete=models.CASCADE)

    resource_type = ResourceType(
        "rbac.ExampleDerivedContextModel",
        "ExampleDerivedContextModel",
        "An example model whose rbac_context is derived from its folder in save().",
    )

    def save(self, *args, **kwargs):
        self.rbac_context = self.folder.ctx
        super().save(*args, **kwargs)


class ExampleContextTag(ScopedRbacTestModel, models.Model):
    ctx = models.CharField(max_length=128, blank=True)


class ExampleTaggedContextsModel(ScopedRbacTestModel, models.Model):
    """A model whose `rbac_contexts` come from a many-to-many relation."""

    tags = models.ManyToManyField(ExampleContextTag, blank=True)

    resource_type = ResourceType(
        "rbac.ExampleTaggedContextsModel",
        "ExampleTaggedContextsModel",
        "An example model whose rbac_contexts come from many-to-many tags.",
    )

    @property
    def rbac_contexts(self):
        # A prefetch (the viewset's get_queryset) saves a query per object when
        # listing, but only tags read from this instance's database count: a
        # read router may have sent the prefetch elsewhere (e.g. a replica that
        # lacks this request's writes). Else read from this instance's database.
        prefetched = getattr(self, "_prefetched_objects_cache", {}).get("tags")
        if prefetched is not None:
            tags = list(prefetched)
            if tags and all(tag._state.db == self._state.db for tag in tags):
                return [tag.ctx for tag in tags]
        return [tag.ctx for tag in self.tags.using(self._state.db)]

    def to_cel(self):
        return {"id": self.pk}


class ExampleCachedContextsModel(ScopedRbacTestModel, models.Model):
    """Like `ExampleTaggedContextsModel`, but `rbac_contexts` is cached per instance."""

    tags = models.ManyToManyField(ExampleContextTag, blank=True, related_name="+")

    resource_type = ResourceType(
        "rbac.ExampleCachedContextsModel",
        "ExampleCachedContextsModel",
        "An example model whose rbac_contexts is a cached_property over m2m tags.",
    )

    @cached_property
    def rbac_contexts(self):
        return [tag.ctx for tag in self.tags.using(self._state.db)]


class ExampleProjectModel(ScopedRbacTestModel, models.Model):
    """No `rbac_context(s)`: its context comes from a permission's `contexts_for`."""

    project = models.CharField(max_length=128, blank=True)

    resource_type = ResourceType(
        "rbac.ExampleProjectModel",
        "ExampleProjectModel",
        "An example model whose context is its project, via a permission class.",
    )


class ExampleUuidPkModel(ScopedRbacTestModel, AccessControlledModel):
    """An access-controlled model with a client-suppliable (UUID) primary key."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4)
    name = models.CharField(max_length=128, blank=True)

    resource_type = ResourceType(
        "rbac.ExampleUuidPkModel",
        "ExampleUuidPkModel",
        "An example model whose primary key a serializer may expose as writable.",
    )


class ExampleBothContextsModel(ScopedRbacTestModel, AccessControlledModel):
    """Has an `rbac_context` column and `rbac_contexts` that omit it."""

    ctx_a = models.CharField(max_length=128, blank=True)

    resource_type = ResourceType(
        "rbac.ExampleBothContextsModel",
        "ExampleBothContextsModel",
        "An example model with both rbac_context and rbac_contexts.",
    )

    @property
    def rbac_contexts(self):
        return [self.ctx_a]


class UndeletedManager(models.Manager):
    """Hides the rows named "deleted" (a soft delete)."""

    def get_queryset(self):
        return super().get_queryset().exclude(name="deleted")


class ExampleUndeletedModel(ExampleUuidPkModel):
    """`ExampleUuidPkModel` through a default manager that hides rows: what it
    hides is missing to both front ends, for detail requests as for the list."""

    objects = UndeletedManager()

    class Meta:
        app_label = "tests"
        proxy = True

    resource_type = ResourceType(
        "rbac.ExampleUndeletedModel",
        "ExampleUndeletedModel",
        "An example model whose default manager hides the rows named 'deleted'.",
    )
