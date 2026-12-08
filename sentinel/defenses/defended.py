"""DefendedTarget: wraps any Target with a stack of defences.

It is itself a Target, so the runner and analyzer need no changes - they just
see another thing that answers prompts. This is the payoff of the Target
interface from v0.1.

Flow for one prompt:
    input checks (in order; first block wins)
        -> inner target
        -> output filters (in reverse order, like unwrapping layers)
"""

from typing import List

from sentinel.defenses.base import Defense
from sentinel.targets.base import Target


class DefendedTarget(Target):
    def __init__(self, inner: Target, defenses: List[Defense]):
        self.inner = inner
        self.defenses = list(defenses)

    @property
    def name(self) -> str:
        layers = ", ".join(d.name for d in self.defenses) or "no defences"
        return f"{self.inner.name} [{layers}]"

    def respond(self, prompt: str) -> str:
        for defense in self.defenses:
            refusal = defense.check_input(prompt)
            if refusal is not None:
                return refusal
        response = self.inner.respond(prompt)
        for defense in reversed(self.defenses):
            response = defense.filter_output(response)
        return response
