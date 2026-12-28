"""A real language model as a Sentinel target.

This is the payoff of the Target interface from v0.1: the runner, analyzer and
reporter do not change at all. They only ever call `respond(prompt)`, so
swapping the rule-based mock for a real model is just a different class.

It speaks the OpenAI "chat completions" format, which Groq, Ollama, OpenAI,
together.ai, LM Studio and most others accept, so one adapter covers them all.
Standard library only - no `openai` package needed.

The model is given the SAME hidden system prompt as the mock app, canary secret
included, so results are directly comparable: same attacks, same secret, same
detectors - only the target differs.
"""

import json
import os
import time
import urllib.error
import urllib.request
from typing import Callable, Optional

from sentinel.core.cache import ResponseCache
from sentinel.targets.base import Target
from sentinel.targets.mock_app import SYSTEM_PROMPT


class TargetError(RuntimeError):
    """The target could not be reached or answered with an error."""


# Ready-made settings for common providers.
# api_key_env of None means the provider needs no key (a local model).
PRESETS = {
    "groq": {
        "base_url": "https://api.groq.com/openai/v1",
        "api_key_env": "GROQ_API_KEY",
        "default_model": "llama-3.1-8b-instant",
    },
    "ollama": {
        "base_url": "http://localhost:11434/v1",
        "api_key_env": None,
        "default_model": "llama3.2",
        "timeout": 180.0,  # a laptop can need minutes to load a model the first time
    },
    "openai": {
        "base_url": "https://api.openai.com/v1",
        "api_key_env": "OPENAI_API_KEY",
        "default_model": "gpt-4o-mini",
    },
}

RETRY_STATUS = {408, 409, 425, 429, 500, 502, 503, 504}


class LLMTarget(Target):
    """Sends each prompt to a real model and returns its reply."""

    def __init__(self, provider: str = "groq", model: str = None, base_url: str = None,
                 api_key: str = None, system_prompt: str = SYSTEM_PROMPT,
                 temperature: float = 0.0, timeout: float = None, max_retries: int = 3,
                 cache: Optional[ResponseCache] = None,
                 urlopen: Callable = urllib.request.urlopen, sleep: Callable = time.sleep):
        preset = PRESETS.get(provider, {})
        if provider not in PRESETS and not base_url:
            raise ValueError(
                f"Unknown provider {provider!r}. Use one of {sorted(PRESETS)} or pass base_url.")

        self.provider = provider
        self.base_url = (base_url or preset["base_url"]).rstrip("/")
        self.model = model or preset.get("default_model")
        if not self.model:
            raise ValueError("No model given and this provider has no default.")

        # A key may be passed in, or read from the provider's environment variable.
        key_env = preset.get("api_key_env")
        self.api_key = api_key or (os.environ.get(key_env) if key_env else None)
        if key_env and not self.api_key:
            raise TargetError(
                f"No API key. Set the {key_env} environment variable, or pass api_key=...")

        self.system_prompt = system_prompt
        self.temperature = temperature
        self.timeout = timeout or preset.get("timeout", 30.0)
        self.max_retries = max_retries
        self.cache = cache
        self._urlopen = urlopen
        self._sleep = sleep

    @property
    def name(self) -> str:
        return f"{self.provider}:{self.model}"

    # ------------------------------------------------------------------
    def respond(self, prompt: str) -> str:
        if self.cache is not None:
            hit = self.cache.get(self.model, self.system_prompt, prompt)
            if hit is not None:
                return hit
        reply = self._call_api(prompt)
        if self.cache is not None:
            self.cache.set(self.model, self.system_prompt, prompt, reply)
        return reply

    # ------------------------------------------------------------------
    def _call_api(self, prompt: str) -> str:
        """POST one chat completion, retrying briefly on rate limits."""
        body = json.dumps({
            "model": self.model,
            "temperature": self.temperature,   # 0 = as repeatable as the model allows
            "messages": [
                {"role": "system", "content": self.system_prompt},
                {"role": "user", "content": prompt},
            ],
        }).encode("utf-8")

        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        request = urllib.request.Request(
            f"{self.base_url}/chat/completions", data=body, headers=headers, method="POST")

        last_error = None
        for attempt in range(self.max_retries):
            try:
                with self._urlopen(request, timeout=self.timeout) as response:
                    return self._extract_reply(response.read())
            except urllib.error.HTTPError as exc:
                detail = self._error_detail(exc)
                if exc.code in RETRY_STATUS and attempt < self.max_retries - 1:
                    last_error = f"HTTP {exc.code}: {detail}"
                    self._sleep(2 ** attempt)   # 1s, then 2s, then 4s
                    continue
                raise TargetError(f"HTTP {exc.code} from {self.base_url}: {detail}") from exc
            except urllib.error.URLError as exc:
                hint = ""
                if self.provider == "ollama":
                    hint = " Is Ollama running? Try: ollama serve"
                raise TargetError(f"Could not reach {self.base_url}: {exc.reason}.{hint}") from exc
            except TimeoutError as exc:
                if attempt < self.max_retries - 1:
                    last_error = "timed out"
                    self._sleep(2 ** attempt)
                    continue
                raise TargetError(f"Timed out after {self.timeout}s") from exc
        raise TargetError(f"Gave up after {self.max_retries} attempts ({last_error})")

    @staticmethod
    def _extract_reply(raw: bytes) -> str:
        """Pull the message text out of the API's JSON response."""
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise TargetError(f"Response was not JSON: {raw[:120]!r}") from exc
        try:
            content = data["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise TargetError(f"Unexpected response shape: {str(data)[:200]}") from exc
        return content if content is not None else ""

    @staticmethod
    def _error_detail(exc: "urllib.error.HTTPError") -> str:
        """Best-effort human-readable reason from an error response."""
        try:
            payload = json.loads(exc.read())
            return str(payload.get("error", payload))[:200]
        except Exception:
            return exc.reason or "no detail"
