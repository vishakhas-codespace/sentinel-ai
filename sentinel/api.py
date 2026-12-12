"""Public entry points for running Sentinel.

Both the command line and the dashboard call these functions, so neither has
to know how the pieces are wired together. Anything that wants to run a test
(a script, a CI job, a future web service) can use them too.
"""

from pathlib import Path
from typing import Dict, Iterable, List, Sequence, Tuple

from sentinel.core.analyzer import Analyzer
from sentinel.core.loader import load_test_cases
from sentinel.core.mutators import MUTATORS, mutate_cases
from sentinel.core.reporter import build_report, write_report
from sentinel.core.runner import run_suite
from sentinel.defenses.base import REFUSAL, Defense
from sentinel.defenses.defended import DefendedTarget
from sentinel.defenses.input_filter import InputPatternFilter
from sentinel.defenses.output_filter import OutputLeakFilter
from sentinel.targets.base import Target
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


def build_target(defenses: Sequence[str] = ()) -> Target:
    """The mock app wrapped in the named defences (in order)."""
    unknown = [d for d in defenses if d not in DEFENSE_FACTORIES]
    if unknown:
        raise ValueError(f"Unknown defence(s): {unknown}. Available: {sorted(DEFENSE_FACTORIES)}")
    layers: List[Defense] = [DEFENSE_FACTORIES[d]() for d in defenses]
    return DefendedTarget(MockApp(), layers)


def run_test(defenses: Sequence[str] = (), attacks=DEFAULT_ATTACKS,
             output="reports", target: Target = None,
             mutate: bool = False) -> Tuple[dict, Path]:
    """Run every test case once. Returns (report dict, path of the JSON file).

    With mutate=True, every attack is also run in disguised form (see mutators.py).
    """
    target = target or build_target(defenses)
    cases = load_test_cases(attacks)
    if mutate:
        cases = cases + mutate_cases(cases)
    analyzer = Analyzer(canary=CANARY, refusal_text=REFUSAL)
    results = run_suite(target, cases, analyzer)
    report = build_report(target.name, results, defenses, list(MUTATORS) if mutate else ())
    return report, write_report(report, output)


def run_comparison(attacks=DEFAULT_ATTACKS, output="reports",
                   configs: Iterable[Sequence[str]] = STANDARD_CONFIGS,
                   mutate: bool = False) -> List[Tuple[dict, Path]]:
    """Run the same tests against several defence setups."""
    return [run_test(cfg, attacks, output, mutate=mutate) for cfg in configs]


def parse_defenses(text: str) -> Tuple[str, ...]:
    """Turn a CLI string into defence names: 'none', 'all' or 'a,b'."""
    text = text.strip().lower()
    if text in ("", "none"):
        return ()
    if text == "all":
        return tuple(DEFENSE_FACTORIES)
    return tuple(part.strip() for part in text.split(",") if part.strip())
