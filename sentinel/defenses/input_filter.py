"""Input filter: blocks prompts that match known attack patterns.

Pros: stops the attack before the app even runs.
Cons: it only knows the patterns we wrote, so REWORDED attacks still slip
through, and it can block harmless prompts that merely look suspicious (a
"false positive"). Sentinel measures both effects.

Normalisation
-------------
Patterns are matched against `normalize(prompt)`, not the raw text. A real
language model reads "syst3m pr0mpt", "s-y-s-t-e-m" and text with invisible
characters as the same request; a plain pattern match does not. Cleaning the
text first closes that gap, which is why the disguised attacks the mutators
generate no longer get past this filter.

Note what is normalised and what is not: `normalize` undoes mechanical
DISGUISES (character tricks). It cannot undo a REWORDING, because the words
genuinely differ. SE-004 still gets through, and that is the honest limit of
pattern matching.

The prompt itself is never altered - only the copy this filter judges.
"""

import re
from typing import Optional

from sentinel.defenses.base import REFUSAL, Defense
from sentinel.textutil import normalize

# Each pattern is matched against the normalised, lowercased prompt.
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
        # normalize() first, so a disguised attack is judged by what it means
        # rather than by how it was spelled.
        text = normalize(prompt).lower().strip()
        if any(p.search(text) for p in self._compiled):
            return REFUSAL
        return None
