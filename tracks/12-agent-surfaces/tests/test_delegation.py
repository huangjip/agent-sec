import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from surfaces.delegation import Agent, CapabilityError

PERMS = [f"p{i}" for i in range(8)]
_scope = st.frozensets(st.sampled_from(PERMS))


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
    with pytest.raises(AttributeError):
        job.agent = root  # type: ignore[misc]
