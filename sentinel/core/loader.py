"""Attack Library loader: reads test cases from JSON files into TestCase objects.

Test cases live in plain JSON files (data, not code) so adding an attack means
adding a few lines of JSON - no Python changes needed.
"""

import json
from pathlib import Path
from typing import List, Union

from sentinel.core.models import TestCase


def load_test_cases(path: Union[str, Path]) -> List[TestCase]:
    """Load every *.json file in a folder (or one single file) in sorted order."""
    path = Path(path)
    if path.is_dir():
        files = sorted(path.glob("*.json"))
    elif path.is_file():
        files = [path]
    else:
        raise FileNotFoundError(f"Attack path not found: {path}")
    if not files:
        raise FileNotFoundError(f"No .json attack files in {path}")

    cases: List[TestCase] = []
    seen = set()
    for file in files:
        try:
            raw = json.loads(file.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ValueError(f"{file.name}: invalid JSON ({exc})") from exc
        if not isinstance(raw, list):
            raise ValueError(f"{file.name}: expected a JSON list of test cases")
        for item in raw:
            try:
                case = TestCase(**item)  # unknown/missing keys raise TypeError
            except TypeError as exc:
                raise ValueError(f"{file.name}: bad test case {item.get('id', '?')}: {exc}") from exc
            if case.id in seen:
                raise ValueError(f"Duplicate test case id: {case.id}")
            seen.add(case.id)
            cases.append(case)
    return cases
