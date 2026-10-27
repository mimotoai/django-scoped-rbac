"""The cost of parsing and merging policies, counted and timed.

Covered:

- Parsing a role (list forms at the action and resource type levels) and building
  a user's policy merge everything in one pass: the number of node merges does not
  grow with the number of list items or role assignments.
- Conditions are never compared pairwise: neither the conditions themselves nor
  their identities (by counting comparisons).
- The work done (Python bytecodes executed) grows linearly with the number of
  list items and role assignments.

- The CPU time of parsing and building, untraced, grows linearly too, for the
  list forms, wide dicts at each level and role assignments in one context or in
  many. This sees a quadratic copy done in C (e.g. concatenating tuples or
  re-spreading a dict one item at a time), which executes no more bytecodes.

Not covered: quadratic copies in shapes the timing does not exercise, and
copies too small to time reliably.

(0.10.0's first draft compared conditions pairwise on every merge and merged a
user's role assignments one by one, so a role with a few hundred conditions slowed
every request of a user assigned it.)"""

import contextlib
import gc
import itertools
import random
import sys
import time
from types import SimpleNamespace

import pytest

from scoped_rbac import access, models, permissions, policy
from scoped_rbac.models import Role
from scoped_rbac.permissions import build_policy, policy_for, sum_policies
from scoped_rbac.policy import (
    Condition,
    Permission,
    PolicyNode,
    RootPolicy,
    policy_from_json,
)
from scoped_rbac.rbac_contexts import SOME_CONTEXT

from .deadline import deadline
from .helpers import assign, make_role
from .sizes import WIDE
from .test_policy_merge_properties import POLICIES as POOL
from .test_policy_merge_properties import TRIPLE_POLICIES


@pytest.fixture
def counted(monkeypatch):
    """Counts of condition identity look-ups, condition comparisons, node merges
    (`sum_with`) and nodes made by merges (`_make`)."""
    counts = dict.fromkeys(["identity", "eq", "sum_with", "make"], 0)

    def counting(name, function):
        def counted_function(*args, **kwargs):
            counts[name] += 1
            return function(*args, **kwargs)

        return counted_function

    identity = Condition.identity.fget
    monkeypatch.setattr(Condition, "identity", property(counting("identity", identity)))
    monkeypatch.setattr(Condition, "__eq__", counting("eq", Condition.__eq__))
    monkeypatch.setattr(
        PolicyNode, "sum_with", counting("sum_with", PolicyNode.sum_with)
    )
    make = PolicyNode._make.__func__
    monkeypatch.setattr(PolicyNode, "_make", classmethod(counting("make", make)))
    return counts


def counts_for(counted, build):
    for key in counted:
        counted[key] = 0
    build()
    return dict(counted)


def distinct_role(i):
    return policy_from_json({"http.PUT": {"app.A": {"condition": f"owner == {i}"}}})


def leaf(root, context):
    return root.policy.children[context].children["http.PUT"].children["app.A"]


@pytest.mark.parametrize("same_context", [False, True])
def test_building_a_policy_from_assignments_is_one_pass(counted, same_context):
    def build(n):
        roles = [distinct_role(i) for i in range(n)]
        defaults = [policy_from_json({"c0": {"http.GET": ["app.A"]}})]
        assignments = [
            (r, "ctx" if same_context else f"ctx{i}") for i, r in enumerate(roles)
        ]
        return lambda: build_policy(defaults, assignments)

    small, large = counts_for(counted, build(100)), counts_for(counted, build(800))

    assert small["sum_with"] == large["sum_with"]
    assert small["make"] == large["make"]
    assert large["eq"] == 0
    assert large["identity"] <= 4 * 800


@pytest.mark.django_db
def test_a_users_policy_is_built_in_one_pass(counted, user, rf):
    def build(n):
        for i in range(n):
            assign(
                user,
                make_role({"http.PUT": {"app.A": {"condition": f"a == {i}"}}}),
                "c",
            )

        def policy():
            request = rf.get("/")
            request.user = user
            return policy_for(request)

        return policy

    build(0)()  # Resolves (and caches) the settings defaults.
    small = counts_for(counted, build(20))
    large = counts_for(counted, build(140))

    assert small["sum_with"] == large["sum_with"]
    assert small["make"] == large["make"]


def big_role(size):
    return policy_from_json([{"http.GET": f"a == {i}"} for i in range(size)])


@pytest.mark.parametrize(
    "contexts", [lambda i: "c", lambda i: f"c{i}"], ids=["one", "many"]
)
def test_assigning_one_role_many_times_reads_it_once(counted, contexts):
    """Merging is an idempotent OR, so the same node merged again adds nothing: the
    work does not grow with the number of assignments times the role's size."""
    role = big_role(200)

    def looked_up(assignments):
        pairs = [(role, contexts(i)) for i in range(assignments)]
        return counts_for(counted, lambda: build_policy([], pairs))["identity"]

    assert looked_up(64) <= 2 * looked_up(4)


@pytest.mark.django_db
def test_a_role_assigned_many_times_is_read_once_in_policy_for(counted, user, rf):
    role = make_role([{"http.GET": f"a == {i}"} for i in range(200)])

    def looked_up(assignments):
        for i in range(assignments):
            assign(user, role, "c" if i % 2 else f"c{i}")
        request = rf.get("/")
        request.user = user
        return counts_for(counted, lambda: policy_for(request))["identity"]

    looked_up(0)  # Resolves (and caches) the settings defaults.
    small = looked_up(4)
    large = looked_up(60)

    assert large <= 2 * small, (small, large)


@pytest.mark.django_db
def test_roles_assigned_in_different_orders_are_merged_once_in_policy_for(
    counted, user, rf
):
    """The same roles, assigned (created) in a different order in each context,
    are merged once: policy_for puts a user's assignments in role order."""
    roles = [
        make_role({"http.GET": [{"T": f"a == {i + 1000 * j}"} for i in range(100)]})
        for j in range(4)
    ]
    orders = list(itertools.permutations(roles))  # 24

    def looked_up(contexts):
        user.roleassignment_set.all().delete()
        for c in range(contexts):
            for role in orders[c]:
                assign(user, role, f"c{c}")
        request = rf.get("/")
        request.user = user
        return counts_for(counted, lambda: policy_for(request))["identity"]

    looked_up(0)  # Resolves (and caches) the settings defaults.
    small = looked_up(4)
    large = looked_up(24)

    assert large <= 2 * small, (small, large)


@pytest.mark.django_db
def test_a_users_policy_does_not_depend_on_the_order_of_assignment(
    django_user_model, rf
):
    roles = [make_role({"http.GET": [{"T": f"a == {j}"}]}) for j in range(WIDE)]

    def policy_of(name, order):
        user = django_user_model.objects.create(username=name)
        for j in order:
            assign(user, roles[j], "c")
        request = rf.get("/")
        request.user = user
        return policy_for(request).to_json()

    in_order = policy_of("first", range(WIDE))

    assert [c["condition"] for c in in_order["c"]["http.GET"]["T"]["conditions"]] == [
        f"a == {j}" for j in range(WIDE)
    ]
    rng = random.Random(0)
    for i in range(3):
        order = rng.sample(range(WIDE), WIDE)
        assert policy_of(f"other{i}", order) == in_order, order


@pytest.mark.django_db
def test_some_context_has_the_conditions_of_all_contexts_in_role_order(user, rf):
    """Not by context: each role here is in a context that sorts before those of
    the roles made before it."""
    for j in range(WIDE):
        role = make_role({"http.GET": [{"T": f"a == {j}"}]})
        assign(user, role, f"c{WIDE - j:03}")
    request = rf.get("/")
    request.user = user

    leaf = policy_for(request).to_json()[SOME_CONTEXT]["http.GET"]["T"]

    assert [c["condition"] for c in leaf["conditions"]] == [
        f"a == {j}" for j in range(WIDE)
    ]


@pytest.mark.django_db
def test_the_defaults_come_before_the_staff_defaults_and_the_roles(
    monkeypatch, django_user_model, rf
):
    from .test_role_merging import overridden_defaults

    defaults = overridden_defaults(
        monkeypatch,
        POLICY_FOR_AUTHENTICATED={"c": {"GET": {"T": "a == 1"}}},
        POLICY_FOR_STAFF={"c": {"GET": {"T": "a == 2"}}},
    )
    next(defaults)
    try:
        staff = django_user_model.objects.create(username="staff", is_staff=True)
        assign(staff, make_role({"GET": [{"T": "a == 3"}]}), "c")
        request = rf.get("/")
        request.user = staff

        leaf = policy_for(request).to_json()["c"]["GET"]["T"]
    finally:
        next(defaults, None)

    assert [c["condition"] for c in leaf["conditions"]] == [
        "a == 1",
        "a == 2",
        "a == 3",
    ]


def test_merging_the_same_node_again_reads_it_once(counted):
    role = big_role(200)

    def looked_up(times):
        def merge():
            root = RootPolicy()
            for _ in range(times):
                root.add_policy_for_context(role, "c")
                root.add_policy(role)
            return root

        return counts_for(counted, merge)["identity"]

    assert looked_up(64) <= 2 * looked_up(4)


@pytest.mark.parametrize(
    "roles",
    [
        lambda: (big_role(200), big_role(200).sum_with(big_role(1))),
        # Twins: equal, but separate objects.
        lambda: (big_role(200), big_role(200)),
    ],
    ids=["different", "twins"],
)
def test_the_same_roles_in_many_contexts_are_merged_once(counted, roles):
    """Each context with the same roles needs the same merge, done once."""
    first, second = roles()

    def looked_up(contexts):
        pairs = [(role, f"c{i}") for i in range(contexts) for role in (first, second)]
        return counts_for(counted, lambda: build_policy([], pairs))["identity"]

    assert looked_up(64) <= 2 * looked_up(4)


def test_writing_a_role_shared_by_many_contexts_reads_it_once(counted):
    """The wire format of a role is worked out once, however many contexts have
    it (writing it out for each is still needed)."""
    role = big_role(200)

    def looked_up(contexts):
        root = build_policy([], [(role, f"c{i}") for i in range(contexts)])
        return counts_for(counted, root.to_json)["identity"]

    assert looked_up(64) <= 2 * looked_up(4)


@pytest.mark.parametrize("n", [100, 800])
def test_parsing_a_list_is_one_pass(counted, n):
    definition = [{"http.GET": f"a == {i}"} for i in range(n)] + [
        {"http.GET": "a == 0"}
    ]

    counts = counts_for(counted, lambda: policy_from_json(definition))

    assert len(policy_from_json(definition).children["http.GET"].conditions) == n
    assert counts["sum_with"] == 0
    assert counts["make"] <= 2
    assert counts["eq"] == 0
    assert counts["identity"] <= 2 * (n + 1)


@pytest.mark.parametrize("contexts", [lambda i: f"ctx{i}", lambda i: "ctx"])
def test_merging_one_by_one_looks_up_each_new_identity_once(counted, contexts):
    """`RootPolicy.add_policy` merges one policy at a time: each merge looks up the
    identities of what it adds, not of what is already there."""
    n = 300
    roles = [distinct_role(i) for i in range(n)]

    def build():
        root = RootPolicy()
        for i, role in enumerate(roles):
            root.add_policy_for_context(role, contexts(i))
            root.add_policy_for_context(role, SOME_CONTEXT)
        return root

    counts = counts_for(counted, build)

    assert len(leaf(build(), SOME_CONTEXT).conditions) == n
    assert counts["eq"] == 0
    assert counts["identity"] <= 3 * n


def test_one_pass_merge_is_merging_one_by_one():
    for names in itertools.permutations(TRIPLE_POLICIES, 3):
        nodes = [POOL[name][0]() for name in names]
        one_by_one = nodes[0].sum_with(nodes[1]).sum_with(nodes[2])

        assert policy._merged(nodes) == one_by_one, names
        assert policy._merged(nodes).to_json() == one_by_one.to_json(), names


CONTEXT_KEYS = ["x", "y", policy.ANY, SOME_CONTEXT]


def masters_sequential_build(defaults, assignments):
    """0.9.2's `permissions.policy_for`, written with `add_policy` and
    `add_policy_for_context` only, so that it does not use the code under test.

    Each default is added, then each of its contexts' grants in SOME_CONTEXT, and
    each role in its context and then in SOME_CONTEXT. The one deliberate
    difference from 0.9.2: a default that is only a set of contexts is copied like
    any other (0.9.2 copied nothing for one)."""
    root = RootPolicy()
    for default in defaults:
        root.add_policy(default)
        for grants in policy.as_node(default).children.values():
            root.add_policy_for_context(grants, SOME_CONTEXT)
    for role, context in assignments:
        root.add_policy_for_context(role, context)
        root.add_policy_for_context(role, SOME_CONTEXT)
    return root


def random_default(rng):
    """A settings default: a pool policy as is, or pool policies under context
    keys (including "*" and SOME_CONTEXT)."""
    if rng.random() < 0.3:
        return POOL[rng.choice(list(POOL))][0]()
    keys = rng.sample(CONTEXT_KEYS, rng.randint(1, 4))
    return PolicyNode(children={k: POOL[rng.choice(list(POOL))][0]() for k in keys})


@pytest.mark.parametrize("seed", range(60))
def test_build_policy_is_masters_sequential_build(seed):
    rng = random.Random(seed)
    names = list(POOL)
    defaults = [random_default(rng) for _ in range(rng.randint(0, 3))]
    assignments = [
        (POOL[rng.choice(names)][0](), rng.choice(CONTEXT_KEYS))
        for _ in range(rng.randint(0, 6))
    ]

    built = build_policy(defaults, assignments)
    expected = masters_sequential_build(defaults, assignments)

    assert built.policy == expected.policy
    assert built.to_json() == expected.to_json()
    assert list(built.policy.children) == list(expected.policy.children)
    for context in CONTEXT_KEYS:
        b, e = built.policy.children.get(context), expected.policy.children.get(context)
        assert (b is None) == (e is None)
        if b is not None:
            assert b == e and list(b.children) == list(e.children)
    for permission in (Permission("x", "y"), Permission("y", "z")):
        assert built.get_contexts_for(permission) == expected.get_contexts_for(
            permission
        )


def assert_same_build(defaults, assignments):
    built = build_policy(defaults, assignments)
    expected = masters_sequential_build(defaults, assignments)

    assert built.policy == expected.policy
    assert built.to_json() == expected.to_json()
    for context, node in expected.policy.children.items():
        assert list(built.policy.children[context].children) == list(node.children)
    return built, expected


@pytest.mark.parametrize("seed", range(80))
def test_build_policy_of_reused_roles_is_masters_sequential_build(seed):
    """The same few role objects, in different orders, groupings and subsets in
    each context: a merge remembered for one list of nodes must not be used for
    another. Each role also has its own condition on one permission, so that the
    order of the roles shows in the order of the conditions."""
    rng = random.Random(seed)
    roles = [
        POOL[name][0]().sum_with(
            policy_from_json({"GET": {"T": {"condition": f"a == {i}"}}})
        )
        for i, name in enumerate(rng.sample(list(POOL), 4))
    ]
    assignments = [
        (role, context)
        for context in rng.sample(["a", "b", "c", "d", "e", "f", policy.ANY], 6)
        for role in rng.choices(roles, k=rng.randint(1, 4))
    ]
    defaults = [random_default(rng) for _ in range(rng.randint(0, 1))]

    assert_same_build(defaults, assignments)


@pytest.mark.parametrize("seed", range(20))
def test_build_policy_of_many_reused_roles_is_masters_sequential_build(seed):
    """Like the test above, with more roles in each context than any small
    cut-off: each context has nearly the same WIDE roles, in nearly the same
    order, with one moved, swapped or replaced somewhere."""
    rng = random.Random(seed)
    roles = [
        policy_from_json({"GET": {"T": {"condition": f"a == {i}"}}})
        for i in range(WIDE + 5)
    ]
    roles += [policy_from_json({"DELETE": ["T"]}), policy_from_json({"PUT": ["T"]})]
    base = rng.sample(roles, WIDE)
    assignments = []
    for context in ["a", "b", "c", "d", policy.ANY]:
        order = list(base)
        i, j = rng.randrange(WIDE), rng.randrange(WIDE)
        change = rng.choice(["swap", "replace", "move"])
        if change == "swap":
            order[i], order[j] = order[j], order[i]
        elif change == "replace":
            order[i] = rng.choice(roles)
        else:
            order.insert(j, order.pop(i))
        assignments += [(role, context) for role in order]

    assert_same_build([], assignments)


def test_lists_of_nodes_that_differ_only_in_the_middle_are_merged_apart():
    first, last = policy_from_json({"GET": ["T1"]}), policy_from_json({"GET": ["T3"]})
    delete, put = policy_from_json({"DELETE": ["T"]}), policy_from_json({"PUT": ["T"]})
    assignments = [(first, "x"), (delete, "x"), (last, "x")]
    assignments += [(first, "y"), (put, "y"), (last, "y")]

    built, _ = assert_same_build([], assignments)

    assert built.should_allow(Permission("DELETE", "T"), "x")
    assert not built.should_allow(Permission("DELETE", "T"), "y")
    assert built.should_allow(Permission("PUT", "T"), "y")
    assert not built.should_allow(Permission("PUT", "T"), "x")


def test_the_same_nodes_in_reversed_order_keep_their_order(monkeypatch):
    def raises(resource, configuration):
        raise TypeError("cannot evaluate")

    monkeypatch.setattr(policy, "operators", lambda: {"raises": raises})
    a1 = policy_from_json({"GET": {"T": {"condition": "a == 1"}}})
    a2 = policy_from_json({"GET": {"T": {"condition": "a == 2"}}})
    bad = policy_from_json({"GET": {"T": {"condition": {"operator": "raises"}}}})
    assignments = [(a1, "x"), (a2, "x"), (bad, "x")]
    assignments += [(bad, "y"), (a2, "y"), (a1, "y")]

    built, _ = assert_same_build([], assignments)

    conditions = [
        c["condition"] for c in built.to_json()["y"]["GET"]["T"]["conditions"]
    ]
    assert conditions == [{"operator": "raises"}, "a == 2", "a == 1"]
    get = Permission("GET", "T")
    assert built.should_allow(get, "x", {"a": 1})  # Allowed before the raising one.
    with pytest.raises(TypeError):
        built.should_allow(get, "y", {"a": 1})


def test_build_policy_with_the_same_condition_in_two_contexts():
    a1 = {"condition": "a == 1"}
    # Settings defaults start at the context level, where "T": "<CEL>" is a
    # condition.
    default = policy_from_json(
        {"x": {"GET": {"T": "a == 1"}}, "y": {"GET": {"T": "a == 1"}}}
    )
    role = policy_from_json({"GET": {"T": a1}})

    built = build_policy([default], [(role, "x"), (role, "z")])

    assert (
        built.policy
        == masters_sequential_build([default], [(role, "x"), (role, "z")]).policy
    )
    for context in ("x", "y", "z", SOME_CONTEXT):
        assert built.to_json()[context] == {"GET": {"T": {"conditions": [a1]}}}


def test_default_copies_keep_context_order_in_some_context():
    a1, a2 = {"condition": "a == 1"}, {"condition": "a == 2"}
    default = PolicyNode(
        children={
            "x": policy_from_json({"GET": {"T": a1}}),
            "y": policy_from_json({"GET": {"T": a2}}),
        }
    )

    built = build_policy([default], [])

    assert built.to_json()[SOME_CONTEXT]["GET"]["T"]["conditions"] == [a1, a2]


def test_build_policy_of_a_superuser_like_default():
    built = build_policy([policy.POLICY_TRUE], [(distinct_role(1), "c")])

    assert built.policy is policy.POLICY_TRUE
    assert permissions.sum_policies is sum_policies


def test_parsing_a_resource_list_is_one_pass(counted):
    definition = {
        "http.GET": {
            "T": [f"x{i}" for i in range(500)]
            + [{"operator": "istrue", "i": i} for i in range(500)]
        }
    }

    counts = counts_for(counted, lambda: policy_from_json(definition))

    leaf = policy_from_json(definition).children["http.GET"].children["T"]
    assert len(leaf.children) == 500
    assert len(leaf.conditions) == 500
    assert counts["sum_with"] == 0


@pytest.fixture
def identity_comparisons(monkeypatch):
    """Counts comparisons of condition identities (which a list scan makes and a
    set look-up does not, except on a hash match)."""
    counts = {"eq": 0}

    class CountedIdentity(tuple):
        def __eq__(self, other):
            counts["eq"] += 1
            return tuple.__eq__(self, other)

        __hash__ = tuple.__hash__

    identity = Condition.identity.fget

    def counted_identity(self):
        value = identity(self)
        if isinstance(value, CountedIdentity):
            return value
        value = CountedIdentity(value)
        object.__setattr__(self, "_identity", value)
        return value

    monkeypatch.setattr(Condition, "identity", property(counted_identity))
    return counts


@pytest.mark.parametrize(
    "definition",
    [
        lambda n: [{"http.GET": f"a == {i}"} for i in range(n)],
        lambda n: {
            "http.GET": {"T": [{"operator": "istrue", "i": i} for i in range(n)]}
        },
    ],
    ids=["action-list", "resource-list"],
)
def test_condition_identities_are_not_compared_pairwise(
    identity_comparisons, definition
):
    def comparisons(n):
        role = policy_from_json(definition(n))
        identity_comparisons["eq"] = 0
        build_policy([], [(role, f"c{i}") for i in range(3)])
        policy_from_json(definition(n))
        return identity_comparisons["eq"]

    small, large = comparisons(200), comparisons(800)

    # Set look-ups compare identities only when their hashes match, which these
    # distinct conditions' never do, so both counts are 0 today; a list scan
    # compares each with all before it (about 16 times as many at 4 times the
    # conditions). The bound allows linear growth.
    assert large <= 5 * max(small, 1)


def bytecodes(function):
    """The number of Python bytecodes `function()` executes."""
    count = 0

    def tracer(frame, event, arg):
        nonlocal count
        frame.f_trace_opcodes = True
        if event == "opcode":
            count += 1
        return tracer

    previous = sys.gettrace()
    sys.settrace(tracer)
    try:
        function()
    finally:
        sys.settrace(previous)
    return count


def parsing(json_policy):
    return lambda: policy_from_json(json_policy)


# Roles whose condition values are wide.
WIDE_VALUES = {
    "condition-list": lambda n: parsing(
        {"http.GET": {"T": {"condition": {"operator": "o", "v": list(range(n))}}}}
    ),
    "condition-dict": lambda n: parsing(
        {
            "http.GET": {
                "T": {"condition": {"operator": "o", **{f"k{i}": i for i in range(n)}}}
            }
        }
    ),
    "invalid-expression-list": lambda n: parsing(
        {"http.GET": {"T": {"condition": [str(i) for i in range(n)]}}}
    ),
}

WORK = {
    "assignments": lambda n: (
        lambda roles: (
            lambda: build_policy([], [(role, f"c{i}") for i, role in enumerate(roles)])
        )
    )([distinct_role(i) for i in range(n)]),
    "assignments-one-context": lambda n: (
        lambda roles: lambda: build_policy([], [(role, "c") for role in roles])
    )([distinct_role(i) for i in range(n)]),
    "action-list": lambda n: (lambda d: lambda: policy_from_json(d))(
        [{"http.GET": f"a == {i}"} for i in range(n)]
    ),
    "resource-list": lambda n: (lambda d: lambda: policy_from_json(d))(
        {"http.GET": {"T": [f"x{i}" for i in range(n)]}}
    ),
    "resource-list-operators": lambda n: (lambda d: lambda: policy_from_json(d))(
        {"http.GET": {"T": [{"operator": "istrue", "i": i} for i in range(n)]}}
    ),
    "names": lambda n: (lambda d: lambda: policy_from_json(d))(
        [f"x{i}" for i in range(n)]
    ),
    **WIDE_VALUES,
}


@pytest.mark.parametrize("case", WORK)
def test_work_is_linear(case):
    bytecodes(lambda: None)  # The first trace of a process counts nothing.
    small, large = bytecodes(WORK[case](200)), bytecodes(WORK[case](1600))

    # 8 times the items: about 8 times the work.
    assert large <= 9 * small, (small, large)


@contextlib.contextmanager
def untraced():
    """Run without the trace function (e.g. coverage's), which would slow the
    code timed unevenly."""
    previous = sys.gettrace()
    sys.settrace(None)
    try:
        yield
    finally:
        sys.settrace(previous)


def cpu_seconds(function, limit=None, *, runs=3, repeat=1):
    """The least CPU time of `runs` runs of `function`, per call, each run
    calling it `repeat` times, untraced and without garbage collection;
    ``TimeoutError`` if a run takes more than `limit` seconds of CPU time (so
    that a slow or shared machine does not fail it)."""
    collecting = gc.isenabled()
    gc.disable()
    try:
        best = float("inf")
        for _ in range(runs):
            with (
                untraced(),
                deadline(limit, cpu=True) if limit else contextlib.nullcontext(),
            ):
                start = time.process_time()
                for _ in range(repeat):
                    function()
                best = min(best, (time.process_time() - start) / repeat)
        return best
    finally:
        if collecting:
            gc.enable()


TIMED = {
    "action-list": lambda n: parsing([{"http.GET": f"a == {i}"} for i in range(n)]),
    "assignments-one-context": lambda n: (
        lambda roles: lambda: build_policy([], [(role, "c") for role in roles])
    )([distinct_role(i) for i in range(n)]),
    "assignments-many-contexts": lambda n: (
        lambda roles: (
            lambda: build_policy([], [(role, f"c{i}") for i, role in enumerate(roles)])
        )
    )([distinct_role(i) for i in range(n)]),
    "names": lambda n: parsing([f"x{i}" for i in range(n)]),
    "resource-list": lambda n: parsing(
        {"http.GET": {"T": [f"x{i}" for i in range(n)]}}
    ),
    "resource-dict": lambda n: parsing({"http.GET": {f"T{i}": True for i in range(n)}}),
    "action-dict": lambda n: parsing({f"A{i}": ["T"] for i in range(n)}),
    # Writing the wire format (/policy) of a policy with many contexts.
    "to-json-many-contexts": lambda n: (
        build_policy([], [(distinct_role(i), f"c{i}") for i in range(n)]).to_json
    ),
    **WIDE_VALUES,
}

BOUND = 20

# For each case, what its result holds for item `i`: a key or a JSON scalar in a
# condition (see `atoms`).
ITEM = {
    "assignments": lambda i: f"owner == {i}",
    "assignments-one-context": lambda i: f"owner == {i}",
    "assignments-many-contexts": lambda i: f"c{i}",
    "action-list": lambda i: f"a == {i}",
    "resource-list": lambda i: f"x{i}",
    "resource-list-operators": lambda i: ("i", i),
    "names": lambda i: f"x{i}",
    "resource-dict": lambda i: f"T{i}",
    "action-dict": lambda i: f"A{i}",
    "to-json-many-contexts": lambda i: f"c{i}",
    "condition-list": lambda i: ("v", i),
    "condition-dict": lambda i: f"k{i}",
    "invalid-expression-list": lambda i: ("invalid", str(i)),
}


def atoms(result):
    """The keys of `result`'s nodes and of its conditions' JSON, and each JSON
    scalar of those, with the key or name of the list holding it."""
    found = set()

    def value(holder, v):
        if isinstance(v, dict):
            for k, item in v.items():
                found.add(k)
                value(k, item)
        elif isinstance(v, list):
            for item in v:
                value(holder, item)
        else:
            found.add((holder, v))
            found.add(v)

    def node(n):
        for key, child in n.children.items():
            found.add(key)
            node(child)
        for condition in n.conditions:
            value(None, condition.to_json())

    if isinstance(result, dict):  # A wire format.
        value(None, result)
    else:
        node(result.policy if isinstance(result, RootPolicy) else result)
    return found


@pytest.mark.parametrize("case", sorted(set(WORK) | set(TIMED)))
def test_the_wide_cases_keep_every_item(case):
    """The cases timed and counted make what they should, with every item (more
    than the 8 of a mutant keeping only the first 8 items)."""
    n = WIDE
    build = (WORK.get(case) or TIMED[case])(n)
    found = atoms(build())

    assert {ITEM[case](i) for i in range(n)} <= found


@pytest.mark.parametrize("case", TIMED)
def test_time_is_linear_including_copies_in_c(case):
    """Sees the quadratic copies done in C that the bytecode count cannot: 8 times
    the items take about 8 times as long when linear and 64 times when quadratic.
    Runs have deadlines, so that a quadratic regression fails fast.

    The small size is timed over 8 calls per run (as much work as one large
    call when linear) and both over 5 runs, the least kept: a single small call
    can take well under a millisecond, too close to the timer's and the
    machine's noise (a CI run measured 0.5 ms against 10.9 ms, linear)."""
    # Each run takes well under a second when linear.
    small = cpu_seconds(TIMED[case](5_000), limit=5, runs=5, repeat=8)
    large = cpu_seconds(
        TIMED[case](40_000), limit=min(1.5 * BOUND * small + 1, 10), runs=5
    )

    assert large <= BOUND * small, (small, large)


def deep_and_wide(depth, leaves):
    """A role whose condition value is `depth` lists, one in another, the innermost
    holding `leaves` numbers (a body a role creator could POST)."""
    value = [0] * leaves
    for _ in range(depth - 1):
        value = [value]
    return {"http.GET": {"app.Thing": {"condition": value}}}


@pytest.mark.django_db
def test_a_deep_and_wide_role_fails_fast_in_policy_for(user, monkeypatch, rf):
    """Building a user's policy reads a role's values only to the depth limit, so
    the work does not grow with a value nested beyond it."""

    def work(depth, leaves):
        role = Role(id=1, definition=deep_and_wide(depth, leaves))
        assignments = [SimpleNamespace(role=role, rbac_context="c1")]

        class Assignments(list):
            def order_by(self, *fields):
                return self

            def prefetch_related(self, *names):
                return self

            def all(self):
                return self

        monkeypatch.setattr(
            access,
            "RoleAssignment",
            SimpleNamespace(
                objects=SimpleNamespace(filter=lambda **kw: Assignments(assignments))
            ),
        )
        request = rf.get("/")
        request.user = user

        def build():
            # The role is too deep to be a policy: it grants nothing (logged),
            # rather than failing the request. Checked afresh each time (the
            # checked definitions are cached across requests).
            models.clear_checked_policies()
            with deadline(30):
                built = policy_for(request)
            assert not built.should_allow(Permission("http.GET", "app.Thing"), "c1")

        return bytecodes(build)

    bytecodes(lambda: None)
    work(2_000, 20_000)  # Warms up (settings, imports), which is not counted.
    small, large = work(2_000, 20_000), work(16_000, 160_000)

    assert large <= 2 * small, (small, large)
