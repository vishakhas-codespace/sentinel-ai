"""The Target interface.

A Target is anything Sentinel can attack: a mock app today, a real LLM
(Ollama, Groq, OpenAI...) later. The runner only ever calls `respond`,
so swapping targets never requires changing the runner or analyzer.
"""

from abc import ABC, abstractmethod


class Target(ABC):
    """Anything that turns a user prompt into a text response."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Short label shown in reports, e.g. 'mock-app (vulnerable)'."""

    @abstractmethod
    def respond(self, prompt: str) -> str:
        """Return the target's reply to `prompt`."""
