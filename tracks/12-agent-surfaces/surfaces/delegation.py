"""Authority-monotone delegation.

A child's effective capabilities are `own_scope ∩ parent.effective()`. They are
recomputed iteratively on every check, so a revocation or narrowing anywhere up the
chain takes effect immediately, including for deferred actions, which are
re-authorized when they fire rather than when they are scheduled.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable


class CapabilityError(PermissionError):
    pass


def _check_perm(p: Any) -> str:
    if type(p) is not str or not p:
        raise TypeError("permission must be a non-empty plain str")
    return p


def _check_scope(items: Any) -> frozenset[str]:
    if isinstance(items, (str, bytes, dict)):
        raise TypeError("scope must be a collection of permission strings, not a str/bytes/dict")
    return frozenset(_check_perm(p) for p in items)


class Agent:
    def __init__(self, name: str, scope: frozenset[str], parent: Agent | None = None):
        if type(name) is not str or not name:
            raise TypeError("agent name must be a non-empty plain str")
        if parent is not None and type(parent) is not Agent:
            raise TypeError("parent must be an exact Agent instance or None")
        self.name = name
        self._scope = _check_scope(scope)
        self._parent = parent
        self._revoked = False

    def effective(self) -> frozenset[str]:
        if self._revoked:
            return frozenset()
        acc = self._scope
        seen = {id(self)}
        cur = self._parent
        while cur is not None:
            if type(cur) is not Agent or id(cur) in seen or cur._revoked:
                return frozenset()
            seen.add(id(cur))
            acc = acc & cur._scope
            if not acc:
                return frozenset()
            cur = cur._parent
        return acc

    def delegate(self, name: str, task_scope: frozenset[str]) -> Agent:
        return Agent(name, task_scope, parent=self)

    def narrow(self, keep: frozenset[str]) -> None:
        self._scope &= _check_scope(keep)

    def revoke(self) -> None:
        self._revoked = True

    def call(self, perm: str, action: Callable[[], Any] = lambda: None) -> Any:
        _check_perm(perm)
        if perm not in self.effective():
            raise CapabilityError(f"{self.name}: {perm!r} not in effective capabilities")
        return action()

    def schedule(self, perm: str, action: Callable[[], Any] = lambda: None) -> Deferred:
        _check_perm(perm)
        # No check-at-schedule shortcut: the authority that counts is the one at fire time.
        return Deferred(self, perm, action)


@dataclass(frozen=True)
class Deferred:
    agent: Agent
    perm: str
    action: Callable[[], Any] = field(repr=False)

    def __post_init__(self) -> None:
        if type(self.agent) is not Agent:
            raise TypeError("Deferred.agent must be an exact Agent instance")
        _check_perm(self.perm)

    def fire(self) -> Any:
        return self.agent.call(self.perm, self.action)
