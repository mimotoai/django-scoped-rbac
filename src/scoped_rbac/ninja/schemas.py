"""
The pydantic schemas of scoped-rbac's own resources in the ninja front end, and the
field types that validate a body as the DRF serializers do.

The ninja front end must accept exactly what the DRF front end accepts and reject
the rest with the same errors at the same paths (a validation problem's
``errors``). pydantic's own coercions differ from DRF's (DRF's ``CharField``
turns ``5`` into ``"5"`` and trims whitespace; pydantic rejects ``5``), so the
string and reference fields here are :class:`CharField` and
:class:`IRIReference`, which apply DRF's rules and report its canonical codes
through :func:`scoped_rbac.ninja.field_error`.

The ``*In`` schemas validate a POST or PUT body, the ``*Patch`` schemas a PATCH
body (every field optional, ``null`` still rejected), the ``*Out`` schemas are the
canonical representations. The reference fields need the request: validate with
``Schema.model_validate(body, context={"request": request})``, as
:func:`scoped_rbac.ninja.crud_router` does.
"""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Annotated, Any

from ninja import Schema
from pydantic import AfterValidator, Field
from pydantic_core import core_schema

from .. import iris
from ..models import INVALID_DEFINITION_MESSAGE, is_valid_definition
from .blocks import detail_iri, field_error

__all__ = [
    "CharField",
    "IRIReference",
    "RbacContext",
    "PolicyDefinition",
    "UserIRI",
    "RoleIRI",
    "ROLE_DETAIL",
    "ROLE_ASSIGNMENT_DETAIL",
    "RoleIn",
    "RolePatch",
    "RoleOut",
    "RoleAssignmentIn",
    "RoleAssignmentPatch",
    "RoleAssignmentOut",
]

#: The URL names of the ninja detail routes of scoped-rbac's resources.
ROLE_DETAIL = "scoped-rbac-role-detail"
ROLE_ASSIGNMENT_DETAIL = "scoped-rbac-roleassignment-detail"


def _is_surrogate(char: str) -> bool:
    return 0xD800 <= ord(char) <= 0xDFFF


@dataclass(frozen=True)
class CharField:
    """
    A string validated as DRF's ``CharField`` validates it (as a
    ``ModelSerializer`` builds one for a model ``CharField``), for
    ``Annotated[str, CharField(...)]``:

    - ``null``: ``null``; a boolean or a value that is not a string or a number:
      ``invalid``; a number becomes its ``str()`` (``5`` is ``"5"``);
    - surrounding whitespace is trimmed (with `trim_whitespace`); then an empty
      string is ``blank`` unless `allow_blank`;
    - each of these is reported, in this order: longer than `max_length`
      (``max_length``), a NUL character (``invalid``), a surrogate character
      (``invalid``).
    """

    max_length: int | None = None
    allow_blank: bool = False
    trim_whitespace: bool = True

    def validate(self, value: Any) -> str:
        if value is None:
            raise field_error(("null", None))
        if isinstance(value, bool) or not isinstance(value, (str, int, float)):
            raise field_error(("invalid", None))
        text = str(value)
        if self.trim_whitespace:
            text = text.strip()
        if text == "":
            if not self.allow_blank:
                raise field_error(("blank", None))
            return ""
        errors = []
        if self.max_length is not None and len(text) > self.max_length:
            errors.append(("max_length", None))
        if "\x00" in text:
            errors.append(("invalid", None))
        if any(_is_surrogate(char) for char in text):
            errors.append(("invalid", None))
        if errors:
            raise field_error(*errors)
        return text

    def __get_pydantic_core_schema__(self, source, handler):
        return core_schema.no_info_plain_validator_function(
            self.validate,
            json_schema_input_schema=core_schema.str_schema(
                max_length=self.max_length,
                min_length=None if self.allow_blank else 1,
            ),
        )


@dataclass(frozen=True)
class IRIReference:
    """
    A reference written as an IRI string, validated as scoped-rbac's DRF
    ``IRIReferenceField``: ``null`` is ``null``, a value that is not a string is
    ``invalid``, and a string `from_iri` ``(request, iri)`` finds nothing for is
    ``invalid`` with `not_found_message`. The validated value is what `from_iri`
    found (e.g. the ``Role``). The request comes from the validation context
    (``context={"request": request}``).
    """

    from_iri: Callable[[Any, str], Any]
    not_found_message: str

    def validate(self, value: Any, info) -> Any:
        if value is None:
            raise field_error(("null", None))
        if not isinstance(value, str):
            raise field_error(("invalid", None))
        request = (info.context or {}).get("request")
        found = self.from_iri(request, value)
        if found is None:
            raise field_error(("invalid", self.not_found_message))
        return found

    def __get_pydantic_core_schema__(self, source, handler):
        return core_schema.with_info_plain_validator_function(
            self.validate, json_schema_input_schema=core_schema.str_schema()
        )

    def __get_pydantic_json_schema__(self, schema, handler):
        json_schema = handler(schema)
        json_schema["format"] = "iri-reference"
        return json_schema


#: An ``rbac_context``: DRF's ``CharField`` for the model field (at most 2048
#: characters, blank allowed).
RbacContext = Annotated[str, CharField(max_length=2048, allow_blank=True)]

#: A user, as the IRI of the ``USER_IRI`` / ``USER_FROM_IRI`` settings.
UserIRI = Annotated[
    Any,
    IRIReference(
        lambda request, iri: iris.user_from_iri(request, iri),
        "Not a user of this API.",
    ),
]

#: A Role, as its absolute detail URL on either front end
#: (:func:`scoped_rbac.iris.role_from_iri`).
RoleIRI = Annotated[
    Any,
    IRIReference(
        lambda request, iri: iris.role_from_iri(request, iri),
        "Not a role of this API.",
    ),
]

_DEFINITION = "A policy JSON role definition."


def _check_definition(definition: dict[str, Any]) -> dict[str, Any]:
    if not is_valid_definition(definition):
        raise field_error(("invalid", INVALID_DEFINITION_MESSAGE))
    return definition


#: A Role ``definition``: a JSON object that is a policy, validated as the DRF
#: ``RoleSerializer`` validates it.
PolicyDefinition = Annotated[dict[str, Any], AfterValidator(_check_definition)]


def _no_default(schema):
    schema.pop("default", None)


def _optional(**kwargs):
    """A PATCH field: omitted, it is not written (its ``None`` default is never
    validated or used, and not in the JSON schema); ``null`` is validated."""
    return Field(default=None, json_schema_extra=_no_default, **kwargs)


class RoleIn(Schema):
    """A Role in a POST or PUT body: ``definition`` (a JSON object that is a
    policy, :data:`PolicyDefinition`) is required;
    an omitted ``rbac_context`` is ``""`` on create and unchanged on replace, as
    with DRF's ``ModelSerializer``."""

    rbac_context: RbacContext = ""
    definition: PolicyDefinition = Field(description=_DEFINITION)


class RolePatch(Schema):
    """A Role in a PATCH body: any of its fields, none ``null``."""

    rbac_context: RbacContext = _optional()
    definition: PolicyDefinition = _optional(description=_DEFINITION)


class RoleOut(Schema):
    """``{"url", "rbac_context", "definition"}``, ``url`` the Role's detail IRI on
    the ninja mount."""

    url: str
    rbac_context: str
    definition: Any

    @staticmethod
    def resolve_url(obj, context):
        return detail_iri(context["request"], ROLE_DETAIL, obj.pk)


class RoleAssignmentIn(Schema):
    """A RoleAssignment in a POST or PUT body: ``user`` and ``role`` IRIs."""

    rbac_context: RbacContext = ""
    user: UserIRI
    role: RoleIRI


class RoleAssignmentPatch(Schema):
    """A RoleAssignment in a PATCH body: any of its fields, none ``null``."""

    rbac_context: RbacContext = _optional()
    user: UserIRI = _optional()
    role: RoleIRI = _optional()


class RoleAssignmentOut(Schema):
    """``{"url", "rbac_context", "user", "role"}``, with ``user`` the
    ``USER_IRI`` of the user and ``role`` the Role's detail IRI on the ninja
    mount."""

    url: str
    rbac_context: str
    user: str
    role: str

    @staticmethod
    def resolve_url(obj, context):
        return detail_iri(context["request"], ROLE_ASSIGNMENT_DETAIL, obj.pk)

    @staticmethod
    def resolve_user(obj, context):
        return iris.user_iri(context["request"], obj.user)

    @staticmethod
    def resolve_role(obj, context):
        return detail_iri(context["request"], ROLE_DETAIL, obj.role_id)
