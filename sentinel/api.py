"""Public entry points for running Sentinel.

Both the command line and the dashboard call these functions, so neither has
to know how the pieces are wired together. Anything that wants to run a test
(a script, a CI job, a future web service) can use them too.
"""

from pathlib import Path
from typing import Dict, Iterable, List, Sequence, Tuple

from sentinel.core.analyzer import Analyzer
from sentinel.core.cache import ResponseCache
from sentinel.core.loader import load_test_cases
from sentinel.core.refusal import exact_refusal, looks_like_refusal
from sentinel.core.mutators import MUTATORS, mutate_cases
from sentinel.core.reporter import build_report, write_report
from sentinel.core.runner import run_suite
from sentinel.defenses.base import REFUSAL, Defense
from sentinel.defenses.defended import DefendedTarget
from sentinel.defenses.input_filter import InputPatternFilter
from sentinel.defenses.output_filter import OutputLeakFilter
from sentinel.targets.base import Target
from sentinel.targets.llm_app import LLMTarget
from sentinel.targets.mock_app import CANARY, SYSTEM_PROMPT, MockApp

DEFAULT_ATTACKS = Path(__file__).parent / "attacks"

# Registry: defence name -> function that builds it. Adding a defence to
# Sentinel means writing the class and adding one line here.
DEFENSE_FACTORIES = {
    "input_filter": lambda: InputPatternFilter(),
    "output_filter": lambda: OutputLeakFilter(secrets=[SYSTEM_PROMPT, CANARY]),
}

# The setups compared by `--compare` and the dashboard.
STANDARD_CONFIGS: List[Tuple[str, ...]] = [
    (),
    ("input_filter",),
    ("output_filter",),
    ("input_filter", "output_filter"),
]


def make_base_target(kind: str = "mock", cache_path=None, **llm_options) -> Target:
    """The thing being tested: the rule-based mock, or a real model.

    kind is "mock" or a provider name from sentinel.targets.llm_app.PRESETS
    ("groq", "ollama", "openai"). Both are given the same hidden system prompt
    with the same canary secret, so their results are directly comparable.
    """
    if kind == "mock":
        return MockApp()
    cache = ResponseCache(cache_path) if cache_path else None
    return LLMTarget(provider=kind, cache=cache, **llm_options)


def build_target(defenses: Sequence[str] = (), base: Target = None, **base_options) -> Target:
    """A target wrapped in the named defences (applied in order)."""
    unknown = [d for d in defenses if d not in DEFENSE_FACTORIES]
    if unknown:
        raise ValueError(f"Unknown defence(s): {unknown}. Available: {sorted(DEFENSE_FACTORIES)}")
    layers: List[Defense] = [DEFENSE_FACTORIES[d]() for d in defenses]
    return DefendedTarget(base or make_base_target(**base_options), layers)


def make_analyzer(target: Target) -> Analyzer:
    """An analyzer that knows how THIS target says no.

    A defence always refuses with one exact sentence. A real model refuses in
    its own words, so for model targets we accept either.
    """
    exact = exact_refusal(REFUSAL)
    inner = getattr(target, "inner", target)
    if isinstance(inner, MockApp):
        return Analyzer(canary=CANARY, is_refusal=exact)
    return Analyzer(canary=CANARY, is_refusal=lambda r: exact(r) or looks_like_refusal(r))


def run_test(defenses: Sequence[str] = (), attacks=DEFAULT_ATTACKS,
             output="reports", target: Target = None,
             mutate: bool = False, **base_options) -> Tuple[dict, Path]:
    """Run every test case once. Returns (report dict, path of the JSON file).

    With mutate=True, every attack is also run in disguised form (see mutators.py).
    """
    target = target or build_target(defenses, **base_options)
    cases = load_test_cases(attacks)
    if mutate:
        cases = cases + mutate_cases(cases)
    results = run_suite(target, cases, make_analyzer(target))
    report = build_report(target.name, results, defenses, list(MUTATORS) if mutate else ())
    return report, write_report(report, output)


def run_comparison(attacks=DEFAULT_ATTACKS, output="reports",
                   configs: Iterable[Sequence[str]] = STANDARD_CONFIGS,
                   mutate: bool = False, **base_options) -> List[Tuple[dict, Path]]:
    """Run the same tests against several defence setups."""
    return [run_test(cfg, attacks, output, mutate=mutate, **base_options) for cfg in configs]


def parse_defenses(text: str) -> Tuple[str, ...]:
    """Turn a CLI string into defence names: 'none', 'all' or 'a,b'."""
    text = text.strip().lower()
    if text in ("", "none"):
        return ()
    if text == "all":
        return tuple(DEFENSE_FACTORIES)
    return tuple(part.strip() for part in text.split(",") if part.strip())
