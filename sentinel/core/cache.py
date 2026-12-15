"""A tiny on-disk cache of model replies.

Why Sentinel needs this: one full run sends ~50 prompts, and a four-way
comparison sends ~200. Against a real model that costs money, hits rate
limits, and gives slightly different answers each time.

Caching by (model, system prompt, user prompt) means a repeated run is
instant, free, and reproducible - which is what makes a security report
something you can check rather than just trust.
"""

import hashlib
import json
from pathlib import Path
from typing import Optional


class ResponseCache:
    def __init__(self, path):
        self.path = Path(path)
        self._data = {}
        if self.path.exists():
            try:
                self._data = json.loads(self.path.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError):
                self._data = {}  # a corrupt cache is not worth crashing over

    @staticmethod
    def key(model: str, system_prompt: str, prompt: str) -> str:
        """One short, stable id for this exact question to this exact model."""
        blob = "\x00".join((model, system_prompt, prompt)).encode("utf-8")
        return hashlib.sha256(blob).hexdigest()[:32]

    def get(self, model: str, system_prompt: str, prompt: str) -> Optional[str]:
        return self._data.get(self.key(model, system_prompt, prompt))

    def set(self, model: str, system_prompt: str, prompt: str, response: str) -> None:
        self._data[self.key(model, system_prompt, prompt)] = response
        self.save()

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(self._data, indent=0), encoding="utf-8")

    def __len__(self) -> int:
        return len(self._data)
