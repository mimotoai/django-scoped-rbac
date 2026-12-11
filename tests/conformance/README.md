# Policy engine conformance fixtures

Language-neutral test cases for implementations of the django-scoped-rbac policy
engine (such as a JavaScript or C++ port). The Python engine passes every case
(`tests/core/test_conformance.py`). The fixtures are generated: change the cases in
`generate.py` (or the engine), then run, from the repository root:

```shell
uv run python tests/conformance/generate.py
```

The policy JSON grammar, the wire format and the evaluation rules are described in
`docs/policies.rst`. This file covers what an implementation needs to run the
fixtures.

Policies are portable, and JSON is their serialisation format: a policy holds only
JSON values (the Python engine rejects anything else when a condition is made), so
what an implementation reads from the wire format is exactly what the server
evaluates.

## Files

Each `fixtures/*.json` file is `{"description": <string>, "cases": [<case>, ...]}`.

A case is an object with:

- `name`: unique within its file.
- `description` (optional).
- The policy's inputs, either:
  - authoring inputs: `defaults` (optional, a list of settings-default policies in
    the policy JSON grammar, whose top level names contexts) and/or `assignments`
    (optional, a list of `{"definition": <role definition in the policy JSON
    grammar>, "context": <string>}`); or
  - `wire_input`: a policy in the wire format.
- `wire`: the policy's expected wire format (what `GET /policy` returns).
- `probes`: a list of requests with their expected outcome:
  `{"context", "action", "resource_type"}` (strings), `"resource"` (any JSON value;
  `null` for no resource), `"expected"` (`"allowed"`, `"denied"` or
  `"undetermined"`), and `"conditions"`: the conditions evaluated to reach the
  decision, in order, each distinct condition once, as the condition's wire JSON
  plus its `"decision"`.

`fixtures/reject.json` is different: `{"description", "cases": [{"name",
"wire_input"}, ...]}`, where each `wire_input` is a malformed wire document that an
implementation must reject (raise an error, not build a policy). A case may have
`"wire_text"` instead: the document as JSON text, for numbers that a JSON value in
the fixture file would not keep as written (such as `9007199254740992.0` or
`1e400`); parse it with the implementation's own JSON reader. Such a case also
has `"number"` (the number as written), and a positive control: `"valid_text"`,
the same document with `"valid_number"` (the limit of the same sign) in its
place, which must be accepted, so that the document is rejected for its number
and nothing else. Likewise, a case
rejected for a value just past a limit (an integer of ±2**53, 65 levels, a lone
surrogate) has a `"valid_input"`: the same document with the value just inside it
(±(2**53 − 1), 64 levels, a surrogate pair such as `"\ud83d\ude00"`), which must be
accepted and written back unchanged.

The documents to reject cover: wrong depth, a leaf-shaped object above the
resource type level, a leaf other than `true` or `{"conditions": [...]}`
(including `false`, numbers, `"true"` and `null`), extra keys, `"conditions"`
that is not a list, a condition of the wrong shape, a message that is not a
string, an invalid marker that is malformed or holds a valid condition, and
values outside I-JSON (numbers out of range, nesting deeper than 64 levels, lone
surrogates; see **Conditions**). (Object keys that are not strings cannot be
written in JSON; an implementation reading another representation must reject
them too.)

Other cases may also give their wire document as `"wire_text"` (in
`fixtures/numbers.json`, numbers written as `1.0`, `1e0`, `-0.0`,
`4294967296.0` and `9007199254740991.0`), to be parsed the same way. Their `wire`
has those numbers as integers, and must be matched as written: `1`, not `1.0`.

## Building the policy from authoring inputs

The policy JSON grammar of defaults and role definitions counts levels from the top
of the definition: a condition object `{"condition": ...}` is read as a condition
only at some levels, and as key names or an invalid condition at others (see
"Where conditions go" in `docs/policies.rst`; the fixtures use it only where it is
a condition). The condition forms below are those of the wire format.

As the server builds a user's policy:

1. Start with the empty policy.
2. For each default, in order: merge it at the top level, then merge each of its
   context-level entries, in order and including a `"*"` context, under the
   context `"__SOME_CONTEXT__"`. (A default's own top-level conditions are not
   copied.)
3. For each assignment, in order: merge the role definition under its context, then
   under `"__SOME_CONTEXT__"`.

Merging is a logical OR: allow-all is or-ed, entries are merged key by key, and
conditions are concatenated, left then right, keeping the first of any exact
duplicates (the same condition with a different message is not a duplicate).

A node that allows all has no entries and no conditions: it allows everything they
could. They are dropped when such a node is made or merged (e.g. a role
`{"http.GET": true}` merged with `[{"http.GET": "a == 1"}]` in a context gives just
`{"http.GET": {"*": true}}` there), and when an allow-all moves down a `"*"` chain
to a leaf in the wire format, that leaf becomes `true`.

## Running a case

For each way the case gives its policy (its authoring inputs or `wire_input`, and
its expected `wire`), build the policy, then check that:

- its wire format equals `wire` exactly (objects compare as JSON objects; condition
  lists in order), and
- every probe evaluates to `expected`, with `conditions` as listed.

Writing the wire format, a node's own allow-all and conditions above the resource
type level go down its chain of `"*"` keys to the leaf, and are listed after the
conditions already in that leaf (those of the node's `"*"` entry), as they are
evaluated after them (case `own_conditions_after_the_any_chain`), keeping the first
of any exact duplicates (case `moved_condition_already_under_any`).

Reading the wire format, a leaf's conditions are kept in order, without exact
duplicates: `{"conditions": [A, A]}` reads as `{"conditions": [A]}`.

Evaluating a probe walks the keys context, action, resource type. At a node
(stopping at the first `allowed`): allow-all is `allowed`; then the entry for the
key, then the `"*"` entry (once, if the key is itself `"*"`), each with the
remaining keys; then the node's conditions in order. The result is `allowed` if
any part is, otherwise `undetermined` if any part is, otherwise `denied`.

Resources in the fixtures are JSON objects, `null` or, for operators only, `true`.
(The Python engine raises an error for a CEL condition on any other resource, such
as `true`, a number, a string or an array; no fixture has one.)
Numbers in resources are integers, and so are those in operator configurations,
except in `fixtures/numbers.json`, where the case `fraction_is_kept` has a `"min"`
of `0.5`.

## Conditions

`{"condition": "<CEL>"}`: a [CEL](https://cel.dev) expression, compiled without
type checking, whose variables are the resource object's top-level members (none if
the resource is `null`). A `true` result is `allowed`, `false` is `denied`, and an
evaluation error (such as a missing variable or field) or a non-boolean result is
`undetermined`. An expression that does not compile (such as `a ==`) is read and
written like any other; the Python engine compiles it when it is first evaluated,
and raises an error then.

`{"condition": {"operator": "<name>", ...configuration}}`: a registered operator,
called with the resource and the whole configuration object. A `null` (`None`)
result is `undetermined`; otherwise a truthy result is `allowed` and a falsy one
`denied`. An operator that is not registered is read and written like any other;
evaluating it raises an error (in the Python engine, a `TypeError`). The fixtures
use two operators:

- `istrue`: `allowed` if the resource is `true`, or an object whose member `"a"`
  equals `3` as a number (so `3.0` counts, and `true` or `"3"` does not);
  otherwise `denied`. Never `undetermined`.
- `a_at_least` (configuration `{"operator": "a_at_least", "min": <number>}`):
  `undetermined` if the resource is not an object, or its member `"a"` is missing
  or not a number (booleans are not numbers); otherwise `allowed` if `a >= min`,
  else `denied`.

Either form may have a `"message"` string, which is part of the condition. A
condition object in the wire format has no other keys: a reader must reject one
that has (`condition_extra_key` in `reject.json`; policy JSON, unlike the wire
format, ignores them at the top level and two levels down, issue #17). In the wire
format `"condition"` is a string or an object with a string `"operator"`; any other
value must be rejected (`condition_object_without_operator`). (In policy JSON,
`{"condition": {"x": 1}}` is kept as the invalid condition
`{"invalid": {"x": 1}, "kind": "cel"}`.)

Values follow I-JSON (RFC 7493):

- A number is judged by its value as a double. Integers are within
  ±(2**53 − 1): a reader must reject a number whose value is outside that range
  however it is written (`9007199254740992`, `9007199254740992.0`, `1e16`; every
  such number is integral), and a number that is not a finite double (`1e400`).
- Numbers are values: a writer writes an integral number within that range as an
  integer (`1`, not `1.0`; `0`, not `-0.0`), and a reader must accept one written
  otherwise (`1.0`, `1e0`, `-0.0`, `9007199254740991.0`) and read it as that
  integer, as the Python engine does.
- Values have at most 64 levels of arrays and objects (an operator configuration,
  or the value of an invalid condition, being the first); a reader must reject a
  deeper one.
- Strings, including object keys, have no lone surrogates (an escape such as
  `"\ud800"` that is not half of a pair); a reader must reject one.

Operators must treat numbers by value and must not depend on the order of an
object's keys: conditions that differ only in those are the same condition (the
Python engine keeps one). A wire document never has duplicate keys in an object;
what a reader does with one is undefined.

`{"invalid": <value>, "kind": "cel" | "operator"}` (with an optional `"message"`):
a condition the policy JSON grammar does not allow, kept so that a policy keeps its
meaning: a CEL expression that is not a string (`"kind": "cel"`), or an operator
configuration whose `"operator"` is not a string (`"kind": "operator"`; the value is
the whole configuration). A reader accepts `"kind": "operator"` with any object
whose `"operator"` is missing or not a string (such as `{"x": 1}` or
`{"operator": 5}`), and rejects any other value, and one whose `"operator"` is a
string (`invalid_valid_operator`, `invalid_operator_not_object`). The server raises
an error when it evaluates one. An
implementation must treat evaluating an invalid condition as an error, and never as
`allowed`. Because the outcome is an error rather than a decision, the fixtures
(`invalid.json`, `wire.json`) include invalid conditions only where no probe
evaluates them: they test that an implementation reads and writes them unchanged.
