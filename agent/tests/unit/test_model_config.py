"""classify_intent model settings: lowest thinking level, opt-in token usage log
(fake Gemini endpoint, no real model)."""

import json
from pathlib import Path

import pytest
from google.genai import types

from wazuh_agent.agent import CLASSIFIER_THINKING, REFUSAL_TEXT, classify_intent

from .conftest import Conversation, respond_text


def _reply_with_usage(**fields) -> tuple[int, dict]:
    return 200, {
        "candidates": [
            {
                "content": {"role": "model", "parts": [{"text": json.dumps(fields)}]},
                "finishReason": "STOP",
            }
        ],
        "usageMetadata": {
            "promptTokenCount": 1200,
            "thoughtsTokenCount": 40,
            "candidatesTokenCount": 30,
            "totalTokenCount": 1270,
        },
        "modelVersion": "gemini-4-hydrogen",
    }


def test_classifier_uses_lowest_thinking_level() -> None:
    assert CLASSIFIER_THINKING.thinking_level == types.ThinkingLevel.LOW
    assert CLASSIFIER_THINKING.thinking_budget is None  # never mixed with a level
    config = classify_intent.generate_content_config
    assert config.thinking_config == CLASSIFIER_THINKING
    assert config.temperature == 0


async def test_thinking_level_is_sent_to_gemini(fake_gemini) -> None:
    fake_gemini.script = [_reply_with_usage(intent="off_topic")]
    events = await Conversation().send("What's the weather in Taipei?")

    body = json.loads(fake_gemini.bodies[0])
    # google-genai writes this field snake_case (thinking_level); value is what matters
    assert list(body["generationConfig"]["thinkingConfig"].values()) == ["LOW"]
    assert respond_text(events) == REFUSAL_TEXT


async def test_usage_log_records_classifier_tokens(
    fake_gemini, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    log = tmp_path / "usage.jsonl"
    monkeypatch.setenv("USAGE_LOG", str(log))
    fake_gemini.script = [_reply_with_usage(intent="off_topic")]
    await Conversation().send("What's the weather in Taipei?")

    rows = [json.loads(line) for line in log.read_text().splitlines()]
    assert rows == [
        {
            "source": "classify_intent",
            "model": "gemini-4-hydrogen",
            "prompt": 1200,
            "thoughts": 40,
            "output": 30,
        }
    ]
