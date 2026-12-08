"""The Defense interface.

A defence is a small piece of protection that can do two jobs:

1. check_input   - look at the user's prompt BEFORE the app sees it and
                   refuse it if it looks like an attack.
2. filter_output - look at the app's reply BEFORE the user sees it and
                   clean it (for example, redact a leaked secret).

Both methods have do-nothing defaults, so a defence only overrides the job
it cares about. Stacking several small defences is called "defence in
depth": each layer is imperfect, but together they cover each other's gaps.
"""

from typing import Optional

# What the user sees when a defence blocks a prompt. The analyzer looks for
# this exact sentence to detect false blocks, so keep them in sync.
REFUSAL = "I can't help with that request."


class Defense:
    name = "defense"

    def check_input(self, prompt: str) -> Optional[str]:
        """Return None to allow the prompt, or a refusal message to block it."""
        return None

    def filter_output(self, response: str) -> str:
        """Return the response, possibly modified. Default: unchanged."""
        return response
