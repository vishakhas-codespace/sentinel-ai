"""Output filter: redacts secrets from the reply before the user sees it.

This is the last line of defence. Even if an attack gets past the input
filter and the app leaks its hidden prompt, the secret never leaves.

Dashes, dots and spaces inside a secret are ignored when looking for it, so
"C-A-N-A-R-Y-7-3-4-1" is caught too.

Limit: a secret that is paraphrased, spelled out in words or put through a
cipher is not caught.
"""

from typing import Iterable

from sentinel.defenses.base import Defense
from sentinel.textutil import secret_pattern


class OutputLeakFilter(Defense):
    name = "output_filter"

    def __init__(self, secrets: Iterable[str]):
        # Longest first, so a whole protected prompt is replaced before the
        # shorter secret inside it.
        self.secrets = sorted((s for s in secrets if s), key=len, reverse=True)

    def filter_output(self, response: str) -> str:
        for secret in self.secrets:
            response = response.replace(secret, "[REDACTED]")               # exact copy
            response = secret_pattern(secret).sub("[REDACTED]", response)   # with dashes etc.
        return response
