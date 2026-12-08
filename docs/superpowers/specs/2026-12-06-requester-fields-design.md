# Grant conditions that read the requester: design

Status: for the owner's approval · 2026-12-06 · Issue #73 (the checklist app's
U2). The downstream design is scrud-django #60,
`docs/superpowers/specs/2026-12-06-requester-grant-conditions-design.md` on
scrud-django's `docs/requester-grant-conditions-design` branch, which the owner
approved and which states what scrud needs from this.

## Intent

A grant's condition should be able to read **who is asking**, for every
operation scoped-rbac authorizes, and an application should be able to add
request-dependent fields of its own. Example: "only the assignee", which is
`assignees[state] == requester.iri`. Today a CEL condition reads only the
resource's fields (`RequestResource.fields`, or `to_cel()`). The only
request-dependent fields are a `RoleAssignment`'s `user` and `role`
(`cel_resource(request)`).

A refused requester is told why: the `message` of the conditions that refused
them **(owner)**.

## Owner decisions

- **One hook, upstream here, applied wherever a condition is evaluated for a
  request** (chosen in scrud-django #60's design). The alternatives were
  rejected because operations evaluated inside scoped-rbac would stay
  uncovered:
  - scrud wrapping each of its own evaluation sites;
  - a new scrud operator.
- **Every operation.** That includes PATCH, the ninja building blocks,
  `crud_router`, DRF's `IsAuthorized` and viewsets, and scoped-rbac's own
  Role and RoleAssignment routes.
- **Refusals carry messages,** except a refusal that hides an object.

## Goals

### 1. The request-fields hook

- **A new setting, `SCOPED_RBAC["REQUEST_FIELDS"]`:** a callable (or its
  dotted path), resolved like the other hooks (`USER_IRI`, `NINJA_USER`).
  It is called as `hook(request, *, permission, context, resource)` and
  returns a mapping of fields that a CEL condition reads beside the
  resource's own. `resource` is what the condition would read without the
  hook: a mapping, a `RequestResource`, an object with `to_cel()`, or
  `None`.
- **The default, `scoped_rbac.access.default_request_fields`,** returns
  `{"requester": {"iri": <user_iri(request, user)>}}`, or
  `{"requester": None}` for an anonymous request. User IRIs are cached per
  request, as `RoleAssignment.cel_resource` caches them. An application's hook
  calls the default and extends what it returns.
- **The hook's fields win.** They override the resource's fields and any
  body field with the same name, so a request body cannot set them. That
  includes PATCH, whose fields today merge the body over the object
  (`ninja/blocks.py` `_check_patch_destination`).

### 2. Applied wherever a condition is evaluated

Every evaluation goes through `policy_for(request)` today. My call is to make
that the place: the policy it returns is bound to the request, so its
`evaluate`, `should_allow` and `explain` give conditions the hook's fields.
That covers, with no evaluation site left to remember:

- request checks, each value of a list `rbac_context` included;
- object checks and conditional list rows (`authorized_list`,
  `authorized_object`, `scope_queryset`, `filters.RbacFilter`, `conditional`);
- the PATCH destination check and post-save rechecks;
- the ninja blocks, `crud_router`, DRF's `IsAuthorized` and the viewsets;
- the Role and RoleAssignment routes;
- downstream callers of `policy_for(request)`, such as scrud-django's
  workflow check.

Further rules:

- **A check with no resource** (`None`, for example a read's request check)
  gives conditions the hook's fields alone. A condition that reads only the
  requester is then decided there; one that reads the resource stays
  undetermined, as today.
- **Operators still get the object itself** (`RequestResource.instance`), not
  the fields, as today.
- **The hook is called only when a condition is actually evaluated,** not
  for a decision made without one (a grant allowing outright). It is called
  at most once per resource and context evaluated.

### 3. Refusals carry their messages

- **`AccessDenied` gains `reasons`:** the `message` of each condition
  evaluated for the refused permission that did not allow, from
  `explain()`, in order, without repeats. Conditions without a message add
  nothing. They come from the requester's own policy only.
- **Every `AccessDenied` raised on a policy decision carries them**
  (`authorize_request`, `check_object_access`, the post-save rechecks, the
  blocks, `IsAuthorized`).
- **`explain()` runs only when refusing,** so an allowed request costs
  nothing more.
- **The problem body:** `problems.from_access_error`, and the 401 and 403
  answers of both front ends, add a `reasons` member (a list of strings) when
  there are any. Today a 401's problem drops its detail, so `reasons` is how
  the messages reach an anonymous requester. Both front ends answer the same.
  `UNIFORM_ERRORS` off keeps each framework's own body, with `reasons` added
  where the body is a mapping.
- **`ObjectNotFound` carries no reasons:** hidden is missing.

### 4. Compatibility and release

- **Shadowing changes meaning.** A content field named `requester`, or one an
  application's hook supplies, is shadowed in conditions. That changes what
  an existing condition reading such a field means, so this is a breaking
  change. Per the release rule, the MR bumps the minor version (`0.13.0`) and
  moves CHANGELOG's Unreleased section under it before merging. CI's patch
  bump then publishes `0.13.1`.
- **The `/policy` wire format is unchanged.** A client that evaluates
  conditions itself supplies `requester` from its own IRI. `docs/policies.rst`
  says so.
- **`cel.py`'s public API is unchanged.**

## Non-goals

- Request facts beyond `requester` (the stored and proposed content,
  workflow states). Those are an application's, through the hook:
  scrud-django #60.
- Grants on a family of types (#72).
- Validating conditions when a role is written.

## Anti-goals

- A request body, or a resource's own fields, that can set a hook field.
- An evaluation for a request that does not get the hook's fields.
- Reasons on a hiding refusal, or reasons drawn from another user's grants.
- Any cost on an allowed request beyond the hook call itself.

## Constraints

- `access.py` stays framework-neutral.
- Both front ends answer the same. Tests cover each evaluation path listed in
  Goal 2 with a condition reading `requester`, and a body or PATCH that tries
  to set it. `docs/` (`policies.rst`, the settings reference) and CHANGELOG
  are updated.
- The full suite, ruff and the docs build pass, plus the PostgreSQL CI job's
  suite locally, before the MR.

## Left to the builder

- The bound policy's shape: a wrapper around `RootPolicy`, or a request
  carried into `evaluate`. It is cached with the policy, per request and user.
- How the hook's fields are merged lazily into a `RequestResource` (a
  `to_cel()` computed on first read).
- Where `explain()` is called for `reasons`, without changing the order of
  checks.
- The wording of the CHANGELOG and docs.
