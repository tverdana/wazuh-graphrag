"""Microsoft GraphRAG 3.3.0 over the shared card corpus: config, index run, usage, stats.

The graphrag project lives in kg/msgraphrag/ (settings.yaml, prompts/, output/; the
LLM cache and logs are gitignored). graphrag is the optional dependency group
`msgraphrag` (`uv sync --extra msgraphrag`); this module imports it lazily, so the
rest of kg works without it.

load_settings() reads settings.yaml with graphrag's loader after putting
GEMINI_API_KEY (environment, or the repo's .env, as kg.retrieval.llm) into the
environment while graphrag parses the file (its `${GEMINI_API_KEY}`; a placeholder when
there is none, as graphrag-local on the local backend makes no Gemini call) and
restores the environment afterwards; nothing else from .env is loaded. Relative
paths in settings.yaml become absolute (relative to kg/msgraphrag/) instead of
graphrag's chdir() into the config directory, so kg runs from any directory, and
the Ollama api_base follows OLLAMA_API_BASE like the other strategies.

run_index() indexes the cards (all, or the given ids into a scratch directory for
a calibration run). graphrag logs failed LLM calls instead of raising (an
extraction error leaves that text unit without entities), so the run counts
ERROR records of the `graphrag` loggers and reports them. Usage comes from the
JSON cache: every LLM response is stored with its `usage`, in one subdirectory per
step (extract_graph, summarize_descriptions, community_reporting,
text_embedding); the entries a run creates are the calls it paid for, entries it
found are reused (a re-run after an interruption pays only for what is missing).
Each run's record is appended to index_run.json next to the index, so the
index's cost is the sum over its runs (phases, re-runs after an interruption).

Prices: USD per 1M tokens, Standard paid tier, output includes thinking tokens
(https://aistudio.google.com/docs/pricing, 2026-11-19).
"""

import asyncio
import contextlib
import json
import logging
import os
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from kg.embeddings import ollama_base
from kg.retrieval import llm

# kg.corpus.CORPUS_FILE; not imported, kg.corpus loads the ETL package (read path)
CORPUS_FILE = Path(__file__).resolve().parents[1] / "data" / "corpus" / "cards.jsonl"
MSGRAPHRAG_DIR = Path(__file__).resolve().parents[1] / "msgraphrag"
OUTPUT_DIR = MSGRAPHRAG_DIR / "output"
CACHE_DIR = MSGRAPHRAG_DIR / "cache"
RUN_FILE = "index_run.json"
KEY_PLACEHOLDER = "no-gemini-api-key"
# graphrag 3.3.0's standard workflows in two phases: the graph (extraction, description
# summaries, clustering), then the reports and embeddings, so the report cost can be
# estimated from the real communities before it is paid
PHASES = {
    "graph": (
        "load_input_documents",
        "create_base_text_units",
        "create_final_documents",
        "extract_graph",
        "finalize_graph",
        "extract_covariates",
        "create_communities",
    ),
    "reports": (
        "create_final_text_units",
        "create_community_reports",
        "generate_text_embeddings",
    ),
}
CACHE_STEPS = (
    "extract_graph",
    "summarize_descriptions",
    "community_reporting",
    "text_embedding",
)
PRICES = {  # model -> (input, output) USD per 1M tokens
    "gemini-3.1-flash-lite": (0.25, 1.50),
    "gemini-4-hydrogen": (llm.GEMINI_PRICE["input"], llm.GEMINI_PRICE["output"]),
}
# settings keys holding a path relative to MSGRAPHRAG_DIR
PATH_KEYS = (
    ("input_storage", "base_dir"),
    ("output_storage", "base_dir"),
    ("reporting", "base_dir"),
    ("vector_store", "db_uri"),
    ("extract_graph", "prompt"),
    ("summarize_descriptions", "prompt"),
    ("extract_claims", "prompt"),
    ("community_reports", "graph_prompt"),
    ("community_reports", "text_prompt"),
    ("local_search", "prompt"),
    ("global_search", "map_prompt"),
    ("global_search", "reduce_prompt"),
    ("global_search", "knowledge_prompt"),
    ("drift_search", "prompt"),
    ("drift_search", "reduce_prompt"),
    ("basic_search", "prompt"),
)


class GraphragError(RuntimeError):
    """graphrag is missing, misconfigured or failed; the message says what to do."""


def require() -> None:
    try:
        import graphrag  # noqa: F401
    except ImportError as e:
        raise GraphragError(
            "graphrag is not installed: run `uv sync --extra msgraphrag` in kg/"
        ) from e


def load_settings(
    output_dir: Path | None = None,
    input_dir: Path | None = None,
):
    """graphrag's GraphRagConfig from kg/msgraphrag/settings.yaml, paths absolute."""
    require()
    from graphrag.config.models.graph_rag_config import GraphRagConfig
    from graphrag_common.config import load_config

    try:
        key = llm.gemini_api_key()
    except llm.AnswerError:  # graphrag-local on the local backend needs no key
        key = KEY_PLACEHOLDER
    with _env("GEMINI_API_KEY", key):  # only while graphrag substitutes ${...}
        raw = load_config(
            config_initializer=dict,
            config_path=MSGRAPHRAG_DIR,
            load_dot_env_file=False,
            set_cwd=False,  # its default chdir()s into kg/msgraphrag/
        )
    for section, key in PATH_KEYS:
        value = raw.get(section, {}).get(key)
        if value and not Path(value).is_absolute():
            raw[section][key] = str(MSGRAPHRAG_DIR / value)
    raw["cache"]["storage"]["base_dir"] = str(CACHE_DIR)
    for model in raw["embedding_models"].values():
        if model.get("model_provider") == "ollama":
            model["api_base"] = ollama_base()
    if output_dir is not None:
        raw["output_storage"]["base_dir"] = str(output_dir)
        raw["vector_store"]["db_uri"] = str(output_dir / "lancedb")
        raw["reporting"]["base_dir"] = str(output_dir / "logs")
    if input_dir is not None:
        raw["input_storage"]["base_dir"] = str(input_dir)
    return GraphRagConfig(**raw)


@contextlib.contextmanager
def _env(name: str, value: str):
    """os.environ[name] = value inside the block, the previous state after it."""
    old = os.environ.get(name)
    os.environ[name] = value
    try:
        yield
    finally:
        if old is None:
            del os.environ[name]
        else:
            os.environ[name] = old


def write_sample(card_ids: list[str], directory: Path) -> Path:
    """The cards with these ids, in corpus order, as directory/cards.jsonl."""
    lines = CORPUS_FILE.read_text(encoding="utf-8").splitlines()
    chosen = [line for line in lines if json.loads(line)["id"] in card_ids]
    found = {json.loads(line)["id"] for line in chosen}
    if missing := sorted(set(card_ids) - found):
        raise GraphragError(f"no cards with ids {missing} in {CORPUS_FILE.name}")
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / CORPUS_FILE.name
    path.write_text("".join(line + "\n" for line in chosen), encoding="utf-8")
    return path


@dataclass
class StepUsage:
    calls: int = 0  # LLM / embedding requests made (cache entries created)
    prompt_tokens: int = 0
    output_tokens: int = 0  # completion tokens, thinking included
    thinking_tokens: int = 0
    cost_usd: float = 0.0
    models: Counter = field(default_factory=Counter)

    def add(self, entry: dict) -> None:
        response = entry.get("result", {}).get("response") or {}
        usage = response.get("usage") or {}
        details = usage.get("completion_tokens_details") or {}
        prompt = usage.get("prompt_tokens") or 0
        output = usage.get("completion_tokens") or 0
        model = str(response.get("model") or "?").removeprefix("models/")
        self.calls += 1
        self.prompt_tokens += prompt
        self.output_tokens += output
        self.thinking_tokens += details.get("reasoning_tokens") or 0
        self.models[model] += 1
        price_in, price_out = PRICES.get(model, (0.0, 0.0))
        self.cost_usd += (prompt * price_in + output * price_out) / 1e6

    def add_counts(self, counts: dict) -> None:
        """Add a recorded as_dict()."""
        self.calls += counts.get("calls", 0)
        self.prompt_tokens += counts.get("prompt_tokens", 0)
        self.output_tokens += counts.get("output_tokens", 0)
        self.thinking_tokens += counts.get("thinking_tokens", 0)
        self.cost_usd += counts.get("cost_usd", 0.0)
        self.models.update(counts.get("models", {}))

    def as_dict(self) -> dict:
        return {
            "calls": self.calls,
            "prompt_tokens": self.prompt_tokens,
            "output_tokens": self.output_tokens,
            "thinking_tokens": self.thinking_tokens,
            "cost_usd": round(self.cost_usd, 6),
            "models": dict(self.models),
        }


def cache_entries(cache_dir: Path = CACHE_DIR) -> dict[str, set[str]]:
    """Cache file names per step."""
    return {
        step: {p.name for p in (cache_dir / step).iterdir() if p.is_file()}
        if (cache_dir / step).is_dir()
        else set()
        for step in CACHE_STEPS
    }


def usage_since(
    before: dict[str, set[str]], cache_dir: Path = CACHE_DIR
) -> dict[str, StepUsage]:
    """Usage of the cache entries created after `before` was taken."""
    out = {}
    for step, names in cache_entries(cache_dir).items():
        usage = StepUsage()
        for name in sorted(names - before.get(step, set())):
            usage.add(json.loads((cache_dir / step / name).read_text("utf-8")))
        out[step] = usage
    return out


class _ErrorCounter(logging.Handler):
    """ERROR records of the graphrag loggers during a run (failed LLM calls)."""

    def __init__(self) -> None:
        super().__init__(logging.ERROR)
        self.messages: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.messages.append(f"{record.name}: {record.getMessage()[:300]}")


class _Progress:
    """graphrag WorkflowCallbacks: one line per workflow."""

    def __init__(self, echo) -> None:
        self.echo = echo
        self.started: dict[str, float] = {}

    def pipeline_start(self, names):
        self.echo(f"workflows: {', '.join(names)}")

    def pipeline_end(self, results):
        pass

    def workflow_start(self, name, instance):
        self.started[name] = time.perf_counter()

    def workflow_end(self, name, instance):
        seconds = time.perf_counter() - self.started.get(name, time.perf_counter())
        self.echo(f"  {name:32} {seconds:7.1f} s")

    def progress(self, progress):
        pass

    def pipeline_error(self, error):
        self.echo(f"  ! pipeline error: {error}")


def run_index(
    output_dir: Path = OUTPUT_DIR,
    card_ids: list[str] | None = None,
    phase: str = "all",
    echo=print,
) -> dict:
    """Index the corpus (or only `card_ids`) into output_dir: every workflow, or one
    phase (PHASES). Appends the run record to output_dir/index_run.json."""
    from graphrag.api import build_index
    from graphrag.config.enums import IndexingMethod

    llm.gemini_api_key()  # fail before graphrag logs one auth error per call
    output_dir = output_dir.resolve()
    input_dir = None
    if card_ids:
        input_dir = output_dir / "input"
        write_sample(card_ids, input_dir)
    config = load_settings(output_dir, input_dir)
    if phase != "all":
        config.workflows = list(PHASES[phase])
    before = cache_entries()
    errors = _ErrorCounter()
    graphrag_logger = logging.getLogger("graphrag")
    graphrag_logger.addHandler(errors)
    start = time.perf_counter()
    try:
        results = asyncio.run(
            build_index(
                config=config,
                method=IndexingMethod.Standard,
                callbacks=[_Progress(echo)],
            )
        )
    finally:
        graphrag_logger.removeHandler(errors)
    seconds = time.perf_counter() - start
    steps = usage_since(before)
    failed = [f"{r.workflow}: {r.error}" for r in results if r.error is not None]
    record = {
        "phase": phase,
        "graphrag": _version("graphrag"),
        "litellm": _version("litellm"),
        "models": {
            name: model.model for name, model in config.completion_models.items()
        }
        | {name: model.model for name, model in config.embedding_models.items()},
        "entity_types": config.extract_graph.entity_types,
        "cards": card_ids or "all",
        "seconds": round(seconds, 1),
        "steps": {step: usage.as_dict() for step, usage in steps.items()},
        "total": _total(steps.values()).as_dict(),
        "workflow_errors": failed,
        "logged_errors": errors.messages,
    }
    runs = [*load_runs(output_dir), record]
    (output_dir / RUN_FILE).write_text(json.dumps({"runs": runs}, indent=2) + "\n")
    return record


def load_runs(output_dir: Path = OUTPUT_DIR) -> list[dict]:
    """Every index run recorded for output_dir (what each one paid)."""
    path = output_dir / RUN_FILE
    return json.loads(path.read_text())["runs"] if path.is_file() else []


def runs_total(runs: list[dict]) -> dict:
    """Usage per step summed over runs."""
    steps = {}
    for step in CACHE_STEPS:
        usage = StepUsage()
        for run in runs:
            usage.add_counts(run["steps"].get(step, {}))
        steps[step] = usage.as_dict()
    total = StepUsage()
    for run in runs:
        total.add_counts(run["total"])
    return {"steps": steps, "total": total.as_dict()}


def read_table(name: str, output_dir: Path = OUTPUT_DIR):
    """One of graphrag's output tables (documents, text_units, entities,
    relationships, communities, community_reports) as a DataFrame."""
    import pandas as pd

    path = output_dir / f"{name}.parquet"
    if not path.is_file():
        raise GraphragError(f"no {path}; run `uv run kg graphrag index`")
    return pd.read_parquet(path)


def stats(output_dir: Path = OUTPUT_DIR) -> dict:
    """Counts of the index: documents, text units, entities by type, relationships,
    communities and reports per level, text units without entities."""
    units = read_table("text_units", output_dir)
    entities = read_table("entities", output_dir)
    communities = read_table("communities", output_dir)
    has_reports = (output_dir / "community_reports.parquet").is_file()
    reports = read_table("community_reports", output_dir) if has_reports else None
    per_doc = units.groupby("document_id").size()
    # from the entities' provenance: works before create_final_text_units too
    with_entities = {t for ids in entities["text_unit_ids"] for t in ids}
    empty = sorted(units.loc[~units["id"].isin(with_entities)]["document_id"])
    return {
        "documents": len(read_table("documents", output_dir)),
        "text_units": len(units),
        "text_units_per_document": {
            int(k): int(v) for k, v in per_doc.value_counts().items()
        },
        "text_units_without_entities": empty,
        "entities": len(entities),
        "entities_by_type": dict(Counter(entities["type"]).most_common()),
        "relationships": len(read_table("relationships", output_dir)),
        "communities_per_level": _per_level(communities),
        "reports_per_level": _per_level(reports) if reports is not None else {},
        "size_mb": round(
            sum(p.stat().st_size for p in output_dir.rglob("*") if p.is_file()) / 1e6,
            2,
        ),
    }


def _per_level(table) -> dict[int, int]:
    return {int(k): int(v) for k, v in sorted(Counter(table["level"]).items())}


def _total(steps) -> StepUsage:
    total = StepUsage()
    for usage in steps:
        total.calls += usage.calls
        total.prompt_tokens += usage.prompt_tokens
        total.output_tokens += usage.output_tokens
        total.thinking_tokens += usage.thinking_tokens
        total.cost_usd += usage.cost_usd
        total.models.update(usage.models)
    return total


def _version(package: str) -> str:
    from importlib.metadata import version

    return version(package)
