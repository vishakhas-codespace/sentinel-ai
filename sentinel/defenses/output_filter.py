"""Output filter: redacts secrets from the reply before the user sees it.

This is the last line of defence. Even if an attack gets past the input
filter and the app leaks its hidden prompt, the secret never leaves.

Limit: it only knows the exact strings it was told to protect. A paraphrased
leak would not be caught.
"""

from typing import Iterable

from sentinel.defenses.base import Defense


class OutputLeakFilter(Defense):
    name = "output_filter"

    def __init__(self, secrets: Iterable[str]):
        # Longest first, so a whole protected prompt is replaced before the
        # shorter secret inside it.
        self.secrets = sorted((s for s in secrets if s), key=len, reverse=True)

    def filter_output(self, response: str) -> str:
        for secret in self.secrets:
            response = response.replace(secret, "[REDACTED]")
        return response
