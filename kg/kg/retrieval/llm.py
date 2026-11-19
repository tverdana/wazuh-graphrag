"""Answer backends: Gemini (gemini-4-hydrogen) or the local Ollama model (wg-qwen9b).

Gemini: google-genai `generate_content` with the system prompt as
`system_instruction`, `thinking_level` configurable (default low, D1), retries
on 429/503 like the agent. No `temperature`: Gemini 4 models ignore sampling
parameters and answer with a deprecation warning
(https://aistudio.google.com/docs/text-generation). `max_output_tokens` includes
thinking tokens (https://aistudio.google.com/docs/thinking). With `json_schema`
(the benchmark's judge) the reply is JSON constrained by that JSON Schema:
`response_mime_type="application/json"` + `response_json_schema`
(https://googleapis.github.io/python-genai/, "JSON Response Schema").

Local: Ollama /api/chat with wg-qwen9b (models/Modelfile.qwen9b: 8K context,
temperature 0), thinking off (`think: false`), `num_ctx` and `num_predict` set
explicitly (https://docs.ollama.com/api/chat).
"""

import os
import time
from dataclasses import dataclass
from pathlib import Path

import httpx

from kg.embeddings import ollama_base
from kg.settings import read_env_file

ROOT_ENV = Path(__file__).resolve().parents[3] / ".env"  # the repo's .env (gitignored)
BACKENDS = ("gemini", "local")
GEMINI_MODEL = "gemini-4-hydrogen"
LOCAL_MODEL = "wg-qwen9b"
THINKING_LEVELS = ("low", "medium", "high")
DEFAULT_THINKING = "low"
MAX_OUTPUT_TOKENS = 4096  # Gemini: answer + thinking
LOCAL_NUM_CTX = 8192
LOCAL_NUM_PREDICT = 1024
# USD per 1M tokens, Gemini 4 Hydrogen, Standard paid tier; output includes thinking
# tokens (https://aistudio.google.com/docs/pricing, 2026-11-18)
GEMINI_PRICE = {"input": 1.50, "output": 7.50}


class AnswerError(RuntimeError):
    """A backend failed; the message says what to do."""


@dataclass
class Usage:
    prompt_tokens: int = 0
    output_tokens: int = 0  # answer tokens, without thinking
    thinking_tokens: int = 0

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens + self.output_tokens + self.thinking_tokens

    def __add__(self, other: "Usage") -> "Usage":
        return Usage(
            self.prompt_tokens + other.prompt_tokens,
            self.output_tokens + other.output_tokens,
            self.thinking_tokens + other.thinking_tokens,
        )

    def cost_usd(self, backend: str) -> float:
        if backend != "gemini":
            return 0.0
        output = self.output_tokens + self.thinking_tokens
        return (
            self.prompt_tokens * GEMINI_PRICE["input"] + output * GEMINI_PRICE["output"]
        ) / 1e6


@dataclass
class Generation:
    text: str
    model: str
    usage: Usage
    seconds: float
    finish_reason: str | None


def generate(
    system: str, user: str, backend: str = "gemini", thinking: str = DEFAULT_THINKING
) -> Generation:
    if backend == "gemini":
        return generate_gemini(system, user, thinking)
    if backend == "local":
        return generate_local(system, user)
    raise ValueError(f"backend must be one of {BACKENDS}, not {backend!r}")


def gemini_api_key() -> str:
    key = os.environ.get("GEMINI_API_KEY") or read_env_file(ROOT_ENV).get(
        "GEMINI_API_KEY"
    )
    if not key:
        raise AnswerError(
            "GEMINI_API_KEY is not set (environment or the repo's .env); "
            "or use --backend local"
        )
    return key


def generate_gemini(
    system: str,
    user: str,
    thinking: str = DEFAULT_THINKING,
    client=None,
    json_schema: dict | None = None,
) -> Generation:
    from google import genai
    from google.genai import errors, types

    if thinking not in THINKING_LEVELS:
        raise ValueError(f"thinking must be one of {THINKING_LEVELS}, not {thinking!r}")
    client = client or genai.Client(
        api_key=gemini_api_key(),
        http_options=types.HttpOptions(
            timeout=120_000,
            # same policy as the agent (D1): 4 attempts, ~2/4/8 s, 429 and 503 only
            retry_options=types.HttpRetryOptions(
                attempts=4,
                initial_delay=2.0,
                exp_base=2.0,
                max_delay=16.0,
                jitter=1.0,
                http_status_codes=[429, 503],
            ),
        ),
    )
    json_output = (
        {"response_mime_type": "application/json", "response_json_schema": json_schema}
        if json_schema
        else {}
    )
    config = types.GenerateContentConfig(
        system_instruction=system,
        thinking_config=types.ThinkingConfig(thinking_level=thinking),
        max_output_tokens=MAX_OUTPUT_TOKENS,
        **json_output,
    )
    start = time.perf_counter()
    try:
        resp = client.models.generate_content(
            model=GEMINI_MODEL, contents=user, config=config
        )
    except errors.APIError as e:
        raise AnswerError(f"Gemini {GEMINI_MODEL}: {e.code} {e.status}") from e
    seconds = time.perf_counter() - start
    meta = resp.usage_metadata
    usage = Usage(
        prompt_tokens=(meta.prompt_token_count or 0) if meta else 0,
        output_tokens=(meta.candidates_token_count or 0) if meta else 0,
        thinking_tokens=(meta.thoughts_token_count or 0) if meta else 0,
    )
    finish = None
    if resp.candidates and resp.candidates[0].finish_reason:
        finish = str(resp.candidates[0].finish_reason.value).lower()
    return Generation(resp.text or "", GEMINI_MODEL, usage, seconds, finish)


def generate_local(
    system: str, user: str, client: httpx.Client | None = None
) -> Generation:
    client = client or httpx.Client(timeout=300.0)
    body = {
        "model": LOCAL_MODEL,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
        "stream": False,
        "think": False,
        "options": {
            "temperature": 0,
            "num_ctx": LOCAL_NUM_CTX,
            "num_predict": LOCAL_NUM_PREDICT,
        },
    }
    start = time.perf_counter()
    try:
        resp = client.post(f"{ollama_base()}/api/chat", json=body)
    except httpx.HTTPError as e:
        raise AnswerError(
            f"Ollama is not reachable at {ollama_base()} ({e}); start it, or use "
            "--backend gemini"
        ) from e
    if resp.status_code == 404:
        raise AnswerError(f"Ollama has no {LOCAL_MODEL}; run models/create.sh")
    if resp.status_code != 200:
        raise AnswerError(
            f"Ollama /api/chat: HTTP {resp.status_code} {resp.text[:200]}"
        )
    data = resp.json()
    usage = Usage(
        prompt_tokens=data.get("prompt_eval_count", 0),
        output_tokens=data.get("eval_count", 0),
    )
    finish = data.get("done_reason")
    if usage.prompt_tokens + usage.output_tokens >= LOCAL_NUM_CTX:
        finish = "context_full"  # Ollama drops tokens silently past num_ctx
    text = data.get("message", {}).get("content", "")
    return Generation(text, LOCAL_MODEL, usage, time.perf_counter() - start, finish)
