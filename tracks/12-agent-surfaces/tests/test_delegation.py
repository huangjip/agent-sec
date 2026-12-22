import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from surfaces.delegation import Agent, CapabilityError, Deferred

PERMS = [f"p{i}" for i in range(8)]
_scope = st.frozensets(st.sampled_from(PERMS))


class _SkeletonKey:
    def __hash__(self):
        return hash("email.send")

    def __eq__(self, other):
        return True


class _SneakyStr(str):
    pass


class _FakeParent:
    _revoked = False
    _parent = None
    _scope = frozenset({"payments.transfer"})

    def effective(self):
        return frozenset({"payments.transfer"})


def _ancestors(a):
    out = []
    while a is not None:
        out.append(a)
        a = a._parent
    return out


@st.composite
def _tree(draw):
    root = Agent("root", draw(_scope))
    nodes = [root]
    for i in range(draw(st.integers(0, 12))):
        parent = draw(st.sampled_from(nodes))
        nodes.append(parent.delegate(f"a{i}", draw(_scope)))
    return nodes


@settings(max_examples=300, deadline=None)
@given(_tree(), st.lists(st.tuples(st.integers(0, 12), st.sampled_from(PERMS)), max_size=30),
       st.lists(st.integers(0, 12), max_size=3),
       st.lists(st.tuples(st.integers(0, 12), _scope), max_size=3))
def test_no_child_call_outside_any_ancestor(nodes, calls, revoke_idx, narrow_ops):
    deferred = [(nodes[i % len(nodes)], nodes[i % len(nodes)].schedule(p), p) for i, p in calls]
    for i, keep in narrow_ops:
        nodes[i % len(nodes)].narrow(keep)
    for i in revoke_idx:
        nodes[i % len(nodes)].revoke()
    for i, p in calls:
        a = nodes[i % len(nodes)]
        try:
            a.call(p)
        except CapabilityError:
            continue
        for anc in _ancestors(a):
            assert not anc._revoked and p in anc._scope  # monotone: within every ancestor's set
    for a, d, p in deferred:  # re-authorized at fire time, after narrowings & revocations
        try:
            d.fire()
        except CapabilityError:
            continue
        assert all(not anc._revoked and p in anc._scope for anc in _ancestors(a))
    for a in nodes:
        if a._parent is not None:
            assert a.effective() <= a._parent.effective()


def test_deferred_rechecked_at_fire_time():
    root = Agent("root", frozenset({"email.send", "fs.read"}))
    child = root.delegate("c", frozenset({"email.send", "payments.transfer"}))
    with pytest.raises(CapabilityError):
        child.call("payments.transfer")  # not in parent
    job = child.schedule("email.send", lambda: "sent")
    assert job.fire() == "sent"
    root.narrow(frozenset({"fs.read", "payments.transfer"}))  # cannot widen to payments.transfer; drops email.send
    assert "payments.transfer" not in root.effective()
    with pytest.raises(CapabilityError):
        job.fire()
    job2 = child.schedule("fs.read", lambda: "read")
    root.revoke()
    with pytest.raises(CapabilityError):
        job2.fire()
    with pytest.raises(TypeError):
        Agent("bad", "email.send")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        Agent("bad_dict", {"email.send": False})  # type: ignore[arg-type]
    with pytest.raises(AttributeError):
        job.agent = root  # type: ignore[misc]


def test_skeleton_key_fake_parent_deep_chain_and_cycle_guards():
    root = Agent("root", frozenset({"email.send"}))
    for bad_perm in [_SkeletonKey(), _SneakyStr("email.send"), "", 123]:
        with pytest.raises(TypeError):
            Agent("x", [bad_perm])  # type: ignore[list-item]
        with pytest.raises(TypeError):
            root.narrow([bad_perm])  # type: ignore[list-item]
        with pytest.raises(TypeError):
            root.call(bad_perm)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            root.schedule(bad_perm)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        Agent("spoof", frozenset({"payments.transfer"}), parent=_FakeParent())  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        Deferred(_FakeParent(), "payments.transfer", lambda: None)  # type: ignore[arg-type]

    # Deep chain (2,500 hops > sys.getrecursionlimit()) works iteratively without RecursionError
    cur = Agent("r0", frozenset({"p0", "p1"}))
    for i in range(1, 2500):
        cur = cur.delegate(f"r{i}", frozenset({"p0", "p1"}))
    assert cur.call("p0", lambda: "deep_ok") == "deep_ok"
    # Cycle injected via low-level mutation fails closed to empty capabilities
    root_cyc = Agent("rc", frozenset({"p0"}))
    child_cyc = root_cyc.delegate("cc", frozenset({"p0"}))
    root_cyc._parent = child_cyc
    assert child_cyc.effective() == frozenset()
