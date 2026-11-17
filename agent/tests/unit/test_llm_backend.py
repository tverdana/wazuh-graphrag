"""LLM_BACKEND=gemini|local selects the model of classify_intent (the only LLM
node). The local backend is tested against a fake Ollama /api/chat endpoint."""

import json
import socket
import threading
from collections.abc import Iterator

import pytest
from google.adk.models import Gemini
from google.adk.models.lite_llm import LiteLlm

from wazuh_agent import agent as agent_module
from wazuh_agent.agent import (
    CLASSIFIER_THINKING,
    MODEL,
    MODEL_RETRY_OPTIONS,
    REFUSAL_TEXT,
    classifier_model,
    classify_intent,
    root_agent,
)

from .conftest import Conversation, FakeGemini, respond_text


def ollama_reply(**fields) -> tuple[int, dict]:
    """A non-streaming Ollama /api/chat response whose content is the IntentResult."""
    return 200, {
        "model": "wg-qwen9b",
        "created_at": "2026-11-17T00:00:00Z",
        "message": {"role": "assistant", "content": json.dumps(fields)},
        "done": True,
        "done_reason": "stop",
        "prompt_eval_count": 900,
        "eval_count": 40,
    }


def _use_local_model(monkeypatch: pytest.MonkeyPatch, api_base: str) -> None:
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)
    monkeypatch.setattr(agent_module, "OLLAMA_API_BASE", api_base)
    model, config = classifier_model("local")
    graph_node = next(
        n for n in root_agent._require_graph().nodes if n.name == classify_intent.name
    )
    monkeypatch.setattr(graph_node, "model", model)
    monkeypatch.setattr(graph_node, "generate_content_config", config)


@pytest.fixture
def fake_ollama(monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeGemini]:
    server = FakeGemini()  # scripted replies, records every POST
    threading.Thread(target=server.serve_forever, daemon=True).start()
    _use_local_model(monkeypatch, server.url)
    yield server
    server.shutdown()


def test_default_backend_is_gemini(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("LLM_BACKEND", raising=False)
    model, config = classifier_model()
    assert isinstance(model, Gemini)
    assert model.model == MODEL
    assert model.retry_options == MODEL_RETRY_OPTIONS
    assert config.thinking_config == CLASSIFIER_THINKING
    assert config.temperature == 0


def test_local_backend_is_ollama_without_thinking(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LLM_BACKEND", " Local ")
    model, config = classifier_model()
    assert isinstance(model, LiteLlm)
    assert model.model == "ollama_chat/wg-qwen9b"
    assert model._additional_args == {
        "api_base": "http://127.0.0.1:11434",
        "reasoning_effort": "none",
    }
    assert config.thinking_config is None
    assert config.temperature == 0


def test_unknown_backend_fails() -> None:
    with pytest.raises(ValueError, match="LLM_BACKEND"):
        classifier_model("openai")


async def test_local_request_has_thinking_off_and_schema(fake_ollama) -> None:
    # LiteLLM follows the chat with a /api/show model-info lookup
    fake_ollama.script = [ollama_reply(intent="off_topic"), (200, {})]
    events = await Conversation().send("What's the weather in Taipei?")

    assert fake_ollama.paths[0] == "/api/chat"
    assert fake_ollama.paths.count("/api/chat") == 1
    body = json.loads(fake_ollama.bodies[0])
    assert body["model"] == "wg-qwen9b"
    assert body["think"] is False
    assert body["stream"] is False
    assert body["options"]["temperature"] == 0
    assert "intent" in body["format"]["properties"]  # IntentResult JSON schema
    # No Gemini credentials needed; the graph runs as with Gemini
    assert not any(e.error_message for e in events)
    assert respond_text(events) == REFUSAL_TEXT


async def test_local_model_unreachable_gives_clear_message(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with socket.socket() as s:  # a free port with nothing listening
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    _use_local_model(monkeypatch, f"http://127.0.0.1:{port}")
    events = await Conversation().send("Which agents are disconnected?")

    errors = [e for e in events if e.error_message]
    assert errors[-1].error_code == "LOCAL_MODEL_FAILED"
    assert "models/create.sh" in errors[-1].error_message
    assert respond_text(events) == ""
