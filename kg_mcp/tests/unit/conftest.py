"""Unit tests make no paid calls: a real Gemini client cannot be created here."""

import pytest


@pytest.fixture(autouse=True)
def no_gemini(monkeypatch) -> None:
    from google import genai

    def refuse(*args, **kwargs):
        raise RuntimeError("unit tests make no Gemini calls; use a fake engine")

    monkeypatch.setattr(genai, "Client", refuse)
