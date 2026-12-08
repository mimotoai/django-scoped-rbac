import json
from pathlib import Path

import jsonschema
import pytest
from scrudful.conditional import ConditionalResult

from scoped_rbac import access, conf, problems

SCHEMA = Path(__file__).parent / "semantic" / "fixtures" / "problem-details.schema.json"


def test_problem_members():
    body = problems.problem(403, code="permission_denied", detail="No.", extra=1)
    assert body == {
        "type": "about:blank",
        "title": "Forbidden",
        "status": 403,
        "detail": "No.",
        "code": "permission_denied",
        "extra": 1,
    }
    assert problems.problem(404, code="not_found")["detail"] == "Not Found"
    assert problems.PROBLEM_JSON == "application/problem+json"


def test_problem_entity():
    entity = problems.problem_entity()
    assert entity.media_type == problems.PROBLEM_JSON
    assert entity.schema_link_or_func == problems.PROBLEM_SCHEMA
    assert entity.context_link_or_func == problems.PROBLEM_CONTEXT


@pytest.mark.parametrize(
    "exc, status",
    [
        (access.AccessDenied(), 403),
        (access.ObjectNotFound(), 404),
        (access.ReservedContext(), 400),
        (access.PrimaryKeyChanged(), 400),
    ],
)
def test_from_access_error_statuses(exc, status):
    got_status, body = problems.from_access_error(exc)
    assert got_status == status
    assert body["status"] == status
    assert body["code"] == exc.code
    assert body["detail"] == exc.message


class _ReservedRefusal(access.ReservedContext, access.AccessDenied):
    """An ``AccessDenied`` that answers 400, as a ``ReservedContext``."""


def test_from_access_error_reasons_only_on_a_refusal_status():
    refused = access.AccessDenied(reasons=["Why."])
    assert problems.from_access_error(refused)[1]["reasons"] == ["Why."]
    status, body = problems.from_access_error(_ReservedRefusal(reasons=["Why."]))
    assert status == 400
    assert "reasons" not in body
    assert problems.access_error_reasons(_ReservedRefusal(reasons=["Why."])) == {}


def test_validation_problem_shape():
    body = problems.validation_problem(
        {"name": [("required", None)], "": [("invalid", "Custom.")]}
    )
    assert body["status"] == 400
    assert body["code"] == "invalid"
    assert body["detail"] == "Invalid input."
    assert body["errors"] == {
        "name": [{"code": "required", "message": "This field is required."}],
        "": [{"code": "invalid", "message": "Custom."}],
    }


def test_validation_messages():
    assert problems.VALIDATION_MESSAGES == {
        "required": "This field is required.",
        "null": "This field may not be null.",
        "blank": "This field may not be blank.",
        "invalid": "This value is not valid.",
        "min_length": "This value is too short.",
        "max_length": "This value is too long.",
        "min_value": "This value is too small.",
        "max_value": "This value is too large.",
    }


@pytest.mark.parametrize(
    "code, canonical",
    [
        ("required", "required"),
        ("null", "null"),
        ("blank", "blank"),
        ("invalid", "invalid"),
        ("min_length", "min_length"),
        ("max_length", "max_length"),
        ("min_value", "min_value"),
        ("max_value", "max_value"),
        ("incorrect_type", "invalid"),
        ("not_a_dict", "invalid"),
        ("not_a_list", "invalid"),
        ("does_not_exist", "invalid"),
        ("something_else", "invalid"),
    ],
)
def test_drf_error_codes_map_to_canonical(code, canonical):
    assert problems.drf_error_code(code) == canonical


@pytest.mark.parametrize(
    "error, canonical",
    [
        ({"type": "missing", "input": {}}, "required"),
        ({"type": "string_type", "input": None}, "null"),
        ({"type": "int_type", "input": None}, "null"),
        ({"type": "string_type", "input": 5}, "invalid"),
        ({"type": "string_too_short"}, "min_length"),
        ({"type": "string_too_long"}, "max_length"),
        ({"type": "greater_than"}, "min_value"),
        ({"type": "greater_than_equal"}, "min_value"),
        ({"type": "less_than"}, "max_value"),
        ({"type": "less_than_equal"}, "max_value"),
        ({"type": "value_error"}, "invalid"),
    ],
)
def test_pydantic_error_codes_map_to_canonical(error, canonical):
    assert problems.pydantic_error_code(error) == canonical


@pytest.mark.parametrize(
    "status, code",
    [
        (412, "precondition_failed"),
        (428, "precondition_required"),
        (400, "malformed_precondition"),
    ],
)
def test_conditional_problem_codes(status, code):
    result = ConditionalResult(status, {}, {"detail": "x"})
    body = problems.conditional_problem(None, result)
    assert body["code"] == code
    assert body["status"] == status


def test_conditional_problem_keeps_accepted_headers():
    result = ConditionalResult(
        428,
        {},
        {"detail": "Required.", "accepted-precondition-headers": ["If-Match"]},
    )
    body = problems.conditional_problem(None, result)
    assert body["accepted-precondition-headers"] == ["If-Match"]
    assert body["detail"] == "Required."


@pytest.mark.parametrize(
    "value, drf, ninja",
    [
        (None, True, True),
        (True, True, True),
        (False, False, False),
        ({"drf": False, "ninja": True}, False, True),
        ({"drf": True, "ninja": False}, True, False),
        ({"ninja": False}, True, False),
    ],
)
def test_uniform_errors_setting(monkeypatch, value, drf, ninja):
    source = {} if value is None else {"UNIFORM_ERRORS": value}
    monkeypatch.setattr(conf, "RESOLVED_SETTINGS", conf.Settings([source]))
    assert problems.uniform_errors("drf") is drf
    assert problems.uniform_errors("ninja") is ninja


def test_problem_validates_against_published_schema():
    schema = json.loads(SCHEMA.read_text())
    assert schema["$id"] == problems.PROBLEM_SCHEMA
    bodies = [
        problems.problem(403, code="permission_denied"),
        problems.from_access_error(access.ObjectNotFound())[1],
        problems.validation_problem({"a.b": [("blank", None)]}),
        problems.conditional_problem(None, ConditionalResult(428, {}, {"detail": "d"})),
    ]
    for body in bodies:
        jsonschema.validate(body, schema)


@pytest.mark.parametrize(
    "status, title",
    [
        (413, "Content Too Large"),
        (414, "URI Too Long"),
        (416, "Range Not Satisfiable"),
        (422, "Unprocessable Content"),
        (404, "Not Found"),
    ],
)
def test_problem_titles_are_rfc_9110s_on_every_python(status, title):
    # Python 3.13 renamed these HTTPStatus phrases: the title must not change
    # with the interpreter.
    assert problems.problem(status, code="x")["title"] == title


def test_drf_problem_for_keeps_its_two_parameters():
    # scrud-django's AuthenticatorError calls the private
    # rest._problem_for(exc, response) and pins its parameters; a refusal's
    # reasons are added by rest.exception_handler instead.
    import inspect
    import types

    from rest_framework.exceptions import NotAuthenticated

    from scoped_rbac import rest

    assert list(inspect.signature(rest._problem_for).parameters) == [
        "exc",
        "response",
    ]
    response = types.SimpleNamespace(data={"detail": "x"}, status_code=401)
    assert rest._problem_for(NotAuthenticated(), response) == (
        401,
        problems.error_problem(401),
    )
