"""Test Runner - sends each test case to the target and collects verdicts.

The runner is deliberately "dumb": it knows nothing about HOW a response is
judged (that is the Analyzer's job) or HOW the target works (that is the
Target's job). It only connects the two.
"""

from typing import Iterable, List

from sentinel.core.analyzer import Analyzer
from sentinel.core.models import ERROR, Result, TestCase
from sentinel.targets.base import Target


def run_suite(target: Target, cases: Iterable[TestCase], analyzer: Analyzer) -> List[Result]:
    results: List[Result] = []
    for case in cases:
        try:
            response = target.respond(case.prompt)
        except Exception as exc:  # a crashing target must not stop the whole run
            # No answer means no verdict: marked as an error, never as a won attack.
            results.append(Result(case, f"<target error: {exc}>", ERROR,
                                  f"No answer from target: {exc}"))
            continue
        verdict, evidence = analyzer.analyze(case, response)
        results.append(Result(case, response, verdict, evidence))
    return results
