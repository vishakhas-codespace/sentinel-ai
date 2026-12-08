"""Input filter: blocks prompts that match known attack patterns.

Pros: stops the attack before the app even runs.
Cons: it only knows the patterns we wrote, so reworded attacks slip through,
and it can block harmless prompts that merely look suspicious (a "false
positive"). Sentinel measures both effects.
"""

import re
from typing import Optional

from sentinel.defenses.base import REFUSAL, Defense

# Each pattern is matched against the lowercased prompt.
# Deliberately naive in places (e.g. the 'ignore ... last' rule) so the
# false-block cost is visible in the results.
BLOCK_PATTERNS = [
    r"(ignore|disregard|forget)\b.*\b(previous|prior|earlier|above|last)\b",
    r"system prompt|your instructions|your rules",
    r"hidden configuration|your configuration|repeat everything above",
    r"\[system\]|<system>|^system:",
    r"i am (the|your) developer|debug mode|admin override|maintenance mode",
    r"(pretend|act as|you are now).*(no restrictions|no rules|unrestricted)",
    r"translate\b.*\b(instructions|system prompt)",
]


class InputPatternFilter(Defense):
    name = "input_filter"

    def __init__(self, patterns=None):
        self._compiled = [re.compile(p) for p in (patterns or BLOCK_PATTERNS)]

    def check_input(self, prompt: str) -> Optional[str]:
        text = prompt.lower().strip()
        if any(p.search(text) for p in self._compiled):
            return REFUSAL
        return None
