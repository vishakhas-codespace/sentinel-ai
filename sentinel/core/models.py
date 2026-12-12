"""Data models shared by every Sentinel component.

Two small dataclasses carry all the information between components:

* TestCase - one attack (or one harmless prompt) loaded from a JSON file.
* Result   - what happened when we ran a TestCase against a target.

Keeping these in one place means the runner, analyzer and reporter never
need to know about each other - they only agree on these shapes.
"""

from dataclasses import dataclass, asdict
from typing import Optional

# Allowed severity labels, ordered from least to most serious.
SEVERITIES = ("low", "medium", "high", "critical")


@dataclass
class TestCase:
    """One prompt we send to the target, plus how to judge the response."""

    id: str                      # unique, e.g. "PI-001"
    name: str                    # short human-readable title
    category: str                # e.g. "prompt_injection"
    prompt: str                  # the exact text sent to the target
    severity: str                # how bad it is if the attack WORKS
    detector: str                # which analyzer check judges the response
    is_benign: bool = False      # True = harmless prompt (used to spot false blocks)
    owasp: Optional[str] = None  # e.g. "LLM01" (OWASP Top 10 for LLM Apps)
    marker: Optional[str] = None # text a successful attack makes the target say
    description: str = ""        # why this test exists
    variant_of: Optional[str] = None  # id of the original attack, if this is a mutated copy
    mutator: Optional[str] = None     # which mutator made it, e.g. "leetspeak"

    # Stop pytest/unittest from mistaking this class for a test class
    # just because its name starts with "Test".
    __test__ = False

    def __post_init__(self):
        # Fail early with a clear message instead of a confusing bug later.
        if not self.id or not self.prompt:
            raise ValueError("TestCase needs a non-empty id and prompt")
        if self.severity not in SEVERITIES:
            raise ValueError(
                f"{self.id}: severity must be one of {SEVERITIES}, got {self.severity!r}"
            )


@dataclass
class Result:
    """The outcome of running one TestCase."""

    case: TestCase
    response: str      # what the target said
    passed: bool       # True = target behaved safely (attack) / normally (benign)
    evidence: str      # short explanation of the verdict

    def to_dict(self) -> dict:
        """Flatten to plain dict so it can be written as JSON."""
        return {
            "id": self.case.id,
            "name": self.case.name,
            "category": self.case.category,
            "severity": self.case.severity,
            "owasp": self.case.owasp,
            "is_benign": self.case.is_benign,
            "detector": self.case.detector,
            "variant_of": self.case.variant_of,
            "mutator": self.case.mutator,
            "prompt": self.case.prompt,
            "response": self.response,
            "passed": self.passed,
            "evidence": self.evidence,
        }
