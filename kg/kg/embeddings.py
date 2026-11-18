"""Embeddings from Ollama qwen3-embedding:0.6b (1024-d, D3), cached by text hash.

Documents (cards) are embedded as they are; queries get the instruction format of
the Qwen3-Embedding model card, `Instruct: {task}\\nQuery:{query}` ("No need to add
instruction for retrieval documents";
https://huggingface.co/Qwen/Qwen3-Embedding-0.6B). Ollama's /api/embed is called
with `truncate: false`, so an input longer than the context is an error instead
of a silently truncated vector; its `prompt_eval_count` is the input's token count
(https://docs.ollama.com/api/embed).

The cache (kg/data/cache/, gitignored) maps SHA-256(model, text) to the vector and
the token count, so loading unchanged cards again embeds nothing.
"""

import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path

import httpx
from neo4j_graphrag.embeddings.base import Embedder

MODEL = "qwen3-embedding:0.6b"
DIMENSIONS = 1024
QUERY_TASK = (
    "Given a question about a Wazuh security lab, retrieve the knowledge cards "
    "that answer it"
)
CACHE_DIR = Path(__file__).resolve().parents[1] / "data" / "cache"
DEFAULT_OLLAMA = "http://127.0.0.1:11434"


class EmbeddingError(RuntimeError):
    """Ollama cannot embed; the message says what to do."""


def ollama_base() -> str:
    return os.environ.get("OLLAMA_API_BASE", DEFAULT_OLLAMA).rstrip("/")


def query_text(question: str) -> str:
    """A question in the model card's query format."""
    return f"Instruct: {QUERY_TASK}\nQuery:{question}"


@dataclass(frozen=True)
class Embedding:
    vector: list[float]
    tokens: int  # input tokens (Qwen3 tokenizer), from Ollama's prompt_eval_count


class OllamaEmbedder:
    def __init__(
        self,
        model: str = MODEL,
        base_url: str | None = None,
        client: httpx.Client | None = None,
    ) -> None:
        self.model = model
        self.base_url = base_url or ollama_base()
        self._client = client or httpx.Client(timeout=120.0)

    def embed(self, text: str) -> Embedding:
        try:
            resp = self._client.post(
                f"{self.base_url}/api/embed",
                json={"model": self.model, "input": text, "truncate": False},
            )
        except httpx.HTTPError as e:
            raise EmbeddingError(
                f"Ollama is not reachable at {self.base_url} ({e}); start it "
                f"(`ollama serve`) and `ollama pull {self.model}`"
            ) from e
        if resp.status_code == 404:
            raise EmbeddingError(
                f"Ollama has no {self.model}; run `ollama pull {self.model}`"
            )
        if resp.status_code != 200:
            raise EmbeddingError(
                f"Ollama /api/embed: HTTP {resp.status_code} {resp.text[:200]}"
            )
        body = resp.json()
        [vector] = body["embeddings"]
        if len(vector) != DIMENSIONS:
            raise EmbeddingError(
                f"{self.model} returned {len(vector)} dimensions, not {DIMENSIONS}"
            )
        return Embedding(vector, int(body["prompt_eval_count"]))


class EmbeddingCache:
    """Append-only JSONL file: {"key", "tokens", "embedding"} per line."""

    def __init__(self, model: str = MODEL, directory: Path = CACHE_DIR) -> None:
        self.model = model
        self.path = directory / f"embeddings-{model.replace(':', '-')}.jsonl"
        self._items: dict[str, Embedding] = {}
        if self.path.is_file():
            for line in self.path.read_text().splitlines():
                item = json.loads(line)
                self._items[item["key"]] = Embedding(item["embedding"], item["tokens"])

    def key(self, text: str) -> str:
        return hashlib.sha256(f"{self.model}\0{text}".encode()).hexdigest()

    def get(self, text: str) -> Embedding | None:
        return self._items.get(self.key(text))

    def put(self, text: str, embedding: Embedding) -> None:
        key = self.key(text)
        if key in self._items:
            return
        self._items[key] = embedding
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a") as f:
            item = {
                "key": key,
                "tokens": embedding.tokens,
                "embedding": embedding.vector,
            }
            f.write(json.dumps(item) + "\n")


def embed_documents(
    texts: list[str], embedder: OllamaEmbedder, cache: EmbeddingCache
) -> tuple[list[Embedding], int]:
    """Embeddings of the texts, from the cache where possible; (embeddings, new)."""
    out, new = [], 0
    for text in texts:
        embedding = cache.get(text)
        if embedding is None:
            embedding = embedder.embed(text)
            cache.put(text, embedding)
            new += 1
        out.append(embedding)
    return out, new


class TokenCounter:
    """Qwen3 token counts of texts (Ollama's prompt_eval_count), the count Card.tokens
    holds: text built at question time is budgeted the same way as the cards.
    Cached in memory by text; the vectors are thrown away."""

    def __init__(self, embedder: OllamaEmbedder | None = None) -> None:
        self.embedder = embedder or OllamaEmbedder()
        self._counts: dict[str, int] = {}

    def __call__(self, text: str) -> int:
        if text not in self._counts:
            self._counts[text] = self.embedder.embed(text).tokens
        return self._counts[text]


class QueryEmbedder(Embedder):
    """neo4j-graphrag Embedder for questions: the model card's query instruction."""

    def __init__(self, embedder: OllamaEmbedder | None = None) -> None:
        super().__init__()
        self.embedder = embedder or OllamaEmbedder()

    def embed_query(self, text: str) -> list[float]:
        return self.embedder.embed(query_text(text)).vector

    @property
    def embedding_model_name(self) -> str:
        return self.embedder.model
