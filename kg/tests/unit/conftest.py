"""Unit tests make no paid calls: a real Gemini client cannot be created here.

Tests of the Gemini backend pass a fake client (llm.generate_gemini(client=...)),
the judge gets a fake `generate`, graphrag a fake model factory.
"""

import pytest


@pytest.fixture(autouse=True)
def no_gemini(monkeypatch) -> None:
    from google import genai

    def refuse(*args, **kwargs):
        raise RuntimeError("unit tests make no Gemini calls; use a fake client")

    monkeypatch.setattr(genai, "Client", refuse)
