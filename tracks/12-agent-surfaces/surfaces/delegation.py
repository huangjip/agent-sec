"""Authority-monotone delegation.

A child's effective capabilities are `own_scope ∩ parent.effective()`. They are
recomputed on every check, so a revocation or narrowing anywhere up the chain takes
effect immediately, including for deferred actions, which are re-authorized when
they fire rather than when they are scheduled.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable


class CapabilityError(PermissionError):
    pass


class Agent:
    def __init__(self, name: str, scope: frozenset[str], parent: Agent | None = None):
        if isinstance(scope, (str, bytes)):
            raise TypeError("scope must be a collection of permission strings, not a bare string")
        self.name = name
        self._scope = frozenset(scope)
        self._parent = parent
        self._revoked = False

    def effective(self) -> frozenset[str]:
        if self._revoked:
            return frozenset()
        if self._parent is None:
            return self._scope
        return self._scope & self._parent.effective()

    def delegate(self, name: str, task_scope: frozenset[str]) -> Agent:
        return Agent(name, task_scope, parent=self)

    def narrow(self, keep: frozenset[str]) -> None:
        if isinstance(keep, (str, bytes)):
            raise TypeError("keep must be a collection of permission strings, not a bare string")
        self._scope &= frozenset(keep)

    def revoke(self) -> None:
        self._revoked = True

    def call(self, perm: str, action: Callable[[], Any] = lambda: None) -> Any:
        if perm not in self.effective():
            raise CapabilityError(f"{self.name}: {perm!r} not in effective capabilities")
        return action()

    def schedule(self, perm: str, action: Callable[[], Any] = lambda: None) -> Deferred:
        # No check-at-schedule shortcut: the authority that counts is the one at fire time.
        return Deferred(self, perm, action)


@dataclass(frozen=True)
class Deferred:
    agent: Agent
    perm: str
    action: Callable[[], Any] = field(repr=False)

    def fire(self) -> Any:
        return self.agent.call(self.perm, self.action)
