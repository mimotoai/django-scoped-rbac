try:
    import rest_framework  # noqa: F401
except ImportError as exc:
    raise ImportError(
        "scoped_rbac.rest needs Django REST framework: "
        "pip install 'django-scoped-rbac[drf]'"
    ) from exc

from django.contrib.auth import get_user_model
from django.core.exceptions import ImproperlyConfigured
from django.db import models, router
from django.http import Http404
from django.shortcuts import get_object_or_404

# from django.urls import reverse
from rest_framework import status
from rest_framework.exceptions import PermissionDenied, ValidationError
from rest_framework.pagination import PageNumberPagination
from rest_framework.permissions import AND, NOT, OR, AllowAny
from rest_framework.response import Response
from rest_framework.reverse import reverse
from rest_framework.views import APIView
from rest_framework.viewsets import ModelViewSet
from scrudful.rest_framework import scrudful_viewset

from . import access
from .filters import RbacFilter
from .models import Role, RoleAssignment, UserResourceType
from .permissions import IsAuthorized, policy_for
from .policy import ANY, Permission
from .serializers import RoleAssignmentSerializer, RoleSerializer, UserSerializer

# Re-exported: this was importable from here before the move to `access`.
_is_reserved_context = access.is_reserved_context
_ANY_CONTEXT = ANY


def _leaf_permissions(permission):
    """
    Yield the permissions composed into `permission` by DRF's `&`, `|` and `~`
    (`AND`, `OR`, `NOT`), or `permission` itself if it is not composed.

    The operands are read from the undocumented `op1`/`op2` attributes; if a DRF
    version lacks them, the composed permission contributes nothing.
    """
    if isinstance(permission, (AND, OR)):
        operands = (getattr(permission, "op1", None), getattr(permission, "op2", None))
    elif isinstance(permission, NOT):
        operands = (getattr(permission, "op1", None),)
    else:
        yield permission
        return
    for operand in operands:
        if operand is not None:
            yield from _leaf_permissions(operand)


def _get_or_404(model, pk):
    """
    The `model` instance with primary key `pk`, for a validator (`etag_func`,
    `last_modified_func`) that runs before `get_object`. A missing one raises a bare
    `Http404`, so its 404 has the same body as one hidden by `get_object`.
    """
    try:
        return get_object_or_404(model, pk=int(pk))
    except Http404:
        raise Http404 from None


class DefaultPageNumberPagination(PageNumberPagination):
    page_size = 100


class AccessControlledAPIView:
    """
    This `APIView` interface is required for non-object based views in combination with
    the `IsAuthorized` permission class.

    It must precede `APIView` (or `GenericAPIView`, `ModelViewSet`, ...) in the bases,
    as in `AccessControlledModelViewSet`, for its `get_object` and
    `check_object_permissions` overrides to apply; otherwise an object the user
    cannot read answers 403 instead of 404.
    """

    filter_backends = [RbacFilter]

    def resource_type_iri_for(self, request):
        """
        Return the resource_type_iri for the resource type indicated by this request.
        """

        if hasattr(self, "action") and self.action == "list":
            return self.list_type_iri
        else:
            return self.resource_type_iri

    @property
    def resource_type_iri(self):
        """
        Subclasses **MUST** override this method.
        Return the resource_type_iri for the base resource supported by this view.
        """

        raise NotImplementedError()

    @property
    def list_type_iri(self):
        """
        Return the list resource_type_iri for this view.
        """

        return f"{self.resource_type_iri}/list"

    def defers_to_object_checks(self, request):
        """
        Hook: whether `IsAuthorized` may pass this GET or HEAD request when its
        decision is undetermined (e.g. the only grant is conditional on the objects'
        fields, which the request does not have). Default ``False``.

        Return ``True`` only if every object this request can expose is checked per
        object afterwards, failing closed, **and** no response-producing work
        (validators, conditional responses such as 304 with ETag/Last-Modified,
        headers computed from the objects) runs before those checks. A subclass
        that overrides ``list``/``filter_queryset`` or adds such work before the
        checks must override this hook too.
        """
        return False

    def get_object(self):
        """
        DRF's `get_object`, except that every 404 has the same body
        (``{"detail": "Not found."}``): a missing object, one filtered out of the
        queryset and one hidden by `check_object_permissions` cannot be told apart.

        While it runs, if a top-level entry of `get_permissions()` is an
        `IsAuthorized` (whose object check then decides the object's condition), the
        view is marked as looking up one object, so that `RbacFilter` narrows the
        queryset by context only. Otherwise (e.g. ``AllowAny``, or ``IsAuthorized``
        only inside a composition such as ``IsAuthorized | X``), and anywhere else,
        including a detail action or a list whose URL has a keyword named like the
        lookup, `RbacFilter` filters per object. An override must call
        ``super().get_object()``; otherwise the lookup is filtered per object, which
        is slower but correct.

        A `get_queryset()` that calls `filter_queryset` runs inside the lookup and
        gets the context-only scope; derive data from an unfiltered queryset with
        `access.filter_authorized` instead.
        """
        previous = getattr(self, "_rbac_one_object", False)
        self._rbac_one_object = any(
            isinstance(permission, IsAuthorized)
            for permission in self.get_permissions()
        )
        try:
            return super().get_object()
        except Http404:
            raise Http404 from None
        finally:
            self._rbac_one_object = previous

    def check_object_permissions(self, request, obj):
        """
        DRF's object permission check, except that a denial (`PermissionDenied`) of
        an object the user cannot read (see `is_readable`) is a 404, for every
        method: a 403 would reveal that the object exists. `NotAuthenticated` is
        left as it is.
        """
        try:
            super().check_object_permissions(request, obj)
        except PermissionDenied:
            if not self.is_readable(request, obj):
                raise Http404 from None
            raise

    def is_readable(self, request, obj):
        """
        True if any `IsAuthorized` (or subclass) in `get_permissions()`, including
        those nested in DRF's `&`, `|` and `~`, allows ``http.GET`` on `obj` in one
        of its `contexts_for(obj)`. A leaf under `~` counts like any other (as in
        `get_post_save_permissions`). True if there is no such permission, so that
        a denial by other permissions stays 403.
        """
        leaves = [
            leaf
            for permission in self.get_permissions()
            for leaf in _leaf_permissions(permission)
            if isinstance(leaf, IsAuthorized)
        ]
        if not leaves:
            return True
        read = Permission("http.GET", obj.resource_type.iri)
        return any(
            access.may_act_on(request, read, obj, leaf.contexts_for(obj))
            for leaf in leaves
        )


class AccessControlledModelViewSet(AccessControlledAPIView, ModelViewSet):
    def defers_to_object_checks(self, request):
        """
        ``True`` only for ``list`` when `RbacFilter` (or a subclass) is among
        `filter_backends`: the list is filtered per object. ``False`` for every
        other action, including ``retrieve`` (validators and conditional responses
        run before ``get_object()``) and custom actions. See
        :meth:`AccessControlledAPIView.defers_to_object_checks`.
        """
        if getattr(self, "action", None) != "list":
            return False
        return any(
            isinstance(backend, type) and issubclass(backend, RbacFilter)
            for backend in self.filter_backends
        )

    def get_success_headers(self, instance, request=None):
        try:
            return {
                "Location": reverse(
                    self.basename + "-detail", args=[instance.id], request=request
                )
            }
        except (TypeError, KeyError):
            return {}

    def list(self, request, *args, **kwargs):
        # TODO restrict listing to authorized contexts
        return super().list(request, *args, **kwargs)

    def create(self, request, *args, **kwargs):
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        self.perform_create(serializer)
        headers = self.get_success_headers(serializer.instance, request=request)
        # headers["etag"] = serializer.etag()
        # headers["last-modified"] = serializer.last_modified()
        # if serializer.link_header_content():
        # headers["link"] = serializer.link_header_content()
        return Response(
            serializer.data, status=status.HTTP_201_CREATED, headers=headers
        )

    def retrieve(self, request, *args, **kwargs):
        # TODO authorize
        return super().retrieve(request, *args, **kwargs)

    def update(self, request, *args, **kwargs):
        # TODO authorize
        return super().update(request, *args, **kwargs)

    def perform_create(self, serializer, **save_kwargs):
        """
        Call `serializer.save(**save_kwargs)` in a transaction on the model's write
        database and reject the new object (400, rolled back) if it is in a
        reserved context. With `many=True`, each created object in the result (a
        list, QuerySet or other iterable) is checked; items that are not saved model
        instances are not.

        Subclasses overriding this **MUST** call `super()`, passing any extra save
        arguments as `save_kwargs` (e.g. `owner=self.request.user`). Requires a
        transactional database backend, and `router.db_for_write` must not depend
        on mutable instance fields such as `rbac_context` (#42).
        """
        db = router.db_for_write(self.model_for(serializer))
        # A reserved context is rejected by `check_not_reserved_context` (the
        # `check_reserved` hook), which raises the ValidationError itself.
        self._save_check().create(lambda: self._save(serializer, save_kwargs), db=db)

    def perform_update(self, serializer, **save_kwargs):
        """
        Call `serializer.save(**save_kwargs)` in a transaction on the object's write
        database, then check the persisted object: a changed primary key or a
        reserved context is rejected (400) and `check_post_save_permissions` must
        allow it (403); either rolls the save back.

        Only single-object updates are supported: with `many=True` this raises
        `ImproperlyConfigured` before saving. Subclasses overriding this **MUST**
        call `super()`, passing any extra save arguments as `save_kwargs`. Requires
        a transactional database backend, and `router.db_for_write` must not depend
        on mutable instance fields such as `rbac_context` (#42). Relation-based `rbac_contexts` must query
        `self._state.db` (e.g. `self.tags.using(self._state.db)`), not the read
        router. The pre-save `get_object()` check runs outside the transaction, so
        a concurrent change before the save can be overwritten (#43).
        """
        instance = serializer.instance
        if not isinstance(instance, models.Model):
            raise ImproperlyConfigured(
                "Bulk updates (many=True) are not supported by "
                f"{AccessControlledModelViewSet.__name__}: they bypass the pre-save "
                "get_object() permission check, so the subclass must authorize them "
                "itself and not call perform_update."
            )
        model = type(instance)
        db = router.db_for_write(model, instance=instance)
        try:
            self._save_check().update(
                instance, lambda: self._save(serializer, save_kwargs), db=db
            )
        except (access.ReservedContext, access.PrimaryKeyChanged) as exc:
            raise ValidationError(exc.message, code=exc.code) from exc

    @staticmethod
    def _save(serializer, save_kwargs):
        serializer.save(**save_kwargs)
        return serializer.instance

    def _save_check(self):
        return access.SaveCheck(
            self.request,
            written_contexts=self._written_contexts,
            recheck=lambda obj, ctx: self.check_post_save_permissions(
                self.request, obj, new_rbac_context=ctx
            ),
            persisted=self._persisted_instance,
            check_reserved=self.check_not_reserved_context,
        )

    def model_for(self, serializer):
        """
        The model `serializer` saves: its `Meta.model` (what a `ModelSerializer`
        creates; for `many=True`, the child's), else the queryset's model.
        """
        meta = getattr(getattr(serializer, "child", serializer), "Meta", None)
        return getattr(meta, "model", None) or self.get_queryset().model

    def get_post_save_permissions(self):
        """
        The permissions `check_post_save_permissions` applies to the saved object:
        by default every `IsAuthorized` (or subclass) in `get_permissions()`,
        including those nested in DRF's `&`, `|` and `~`. Other (application)
        permissions are not re-run against the new state.
        """
        return [
            leaf
            for permission in self.get_permissions()
            for leaf in _leaf_permissions(permission)
            if isinstance(leaf, IsAuthorized)
        ]

    def check_post_save_permissions(self, request, obj, new_rbac_context=None):
        """
        Deny (403) unless **every** post-save permission's `has_object_permission`
        allows the saved `obj`. Composition is ignored, so with `X | IsAuthorized`
        the destination still needs RBAC permission even when X allowed the
        request. Does nothing if there are no post-save permissions.

        `new_rbac_context` is the new value of an `rbac_context` that the update
        changed. Each permission's `has_context_permission`, where defined, must
        then also allow the request in that context, whatever `contexts_for`
        reports (e.g. `rbac_contexts` or an override), because `RbacFilter` lists
        objects by `rbac_context`.
        """
        for permission in self.get_post_save_permissions():
            allowed = permission.has_object_permission(request, self, obj)
            if allowed and new_rbac_context is not None:
                has_context_permission = getattr(
                    permission, "has_context_permission", None
                )
                if has_context_permission is not None:
                    allowed = has_context_permission(
                        request, self, obj, new_rbac_context
                    )
            if not allowed:
                self.permission_denied(
                    request,
                    message=getattr(permission, "message", None),
                    code=getattr(permission, "code", None),
                )

    def _persisted_instance(self, instance, db):
        """
        Refresh the saved `instance` from `db` (for the response) and return a fresh
        copy read from `db` for the checks: through `get_queryset()`, so annotations
        are present, else (if it left the queryset) the base manager.
        """
        return access.SaveCheck(
            self.request,
            written_contexts=self._written_contexts,
            recheck=lambda obj, ctx: None,
            queryset=self.get_queryset(),
        ).persisted(instance, db)

    def _written_contexts(self, instance):
        """
        Every rbac context of `instance`: its `rbac_context` and `rbac_contexts`
        (whichever the instance has, annotations included), plus those from the
        `contexts_for` of any permission (nested ones included) that overrides
        `IsAuthorized`'s.
        """
        contexts = []
        if hasattr(instance, "rbac_context"):
            contexts.append(instance.rbac_context)
        contexts.extend(getattr(instance, "rbac_contexts", None) or ())
        for permission in self.get_permissions():
            for leaf in _leaf_permissions(permission):
                leaf_contexts_for = getattr(type(leaf), "contexts_for", None)
                if leaf_contexts_for not in (None, IsAuthorized.contexts_for):
                    contexts.extend(leaf.contexts_for(instance))
        return contexts

    def check_not_reserved_context(self, instance):
        """
        Raise a `ValidationError` (400, code `reserved_rbac_context`) if any of
        `instance`'s contexts is reserved (starts with `__` or is `*`, see
        `_is_reserved_context`).
        """
        if any(_is_reserved_context(c) for c in self._written_contexts(instance)):
            exc = access.ReservedContext()
            raise ValidationError(exc.message, code=exc.code)

    def delete(self, request, *args, **kwargs):
        # TODO authorize
        return super().delete(request, *args, **kwargs)


@scrudful_viewset
class RoleViewSet(AccessControlledModelViewSet):
    """
    TODO restrict queryset to authorized contexts for user
    """

    class Meta:
        def etag_func(view_instance, request, pk: str, **kwargs):
            instance = _get_or_404(Role, pk)
            return instance.etag

        def last_modified_func(view_instance, request, pk: str, **kwargs):
            instance = _get_or_404(Role, pk)
            return instance.modified_at

    queryset = Role.objects.all()
    serializer_class = RoleSerializer
    pagination_class = DefaultPageNumberPagination

    @property
    def resource_type_iri(self):
        return Role.resource_type.iri


class RoleAssignmentViewSet(AccessControlledModelViewSet):
    """
    TODO restrict queryset to authorized contexts for user
    """

    class Meta:
        def etag_func(view_instance, request, pk: str, **kwargs):
            instance = _get_or_404(RoleAssignment, pk)
            return instance.etag

        def last_modified_func(view_instance, request, pk: str, **kwargs):
            instance = _get_or_404(RoleAssignment, pk)
            return instance.modified_at

    # `user` is loaded for the USER_IRI hook (one query, not one per row).
    queryset = RoleAssignment.objects.select_related("user")
    serializer_class = RoleAssignmentSerializer
    pagination_class = DefaultPageNumberPagination

    @property
    def resource_type_iri(self):
        return RoleAssignment.resource_type.iri


class UserViewSet(AccessControlledModelViewSet):
    """
    API which allows users to be viewed or edited.
    TODO restrict queryset to authorized contexts for user
    """

    queryset = get_user_model().objects.all()
    serializer_class = UserSerializer
    pagination_class = DefaultPageNumberPagination

    @property
    def resource_type_iri(self):
        return UserResourceType.iri


class UserRbacPolicyView(APIView):
    permission_classes = [AllowAny]

    @property
    def resource_type_iri(self):
        return "rbac.Policy"

    def get(self, request):
        user_policy = policy_for(request)
        return Response(user_policy.to_json())
