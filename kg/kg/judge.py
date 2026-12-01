"""LLM judge of the benchmark (D30): gemini-4-hydrogen, thinking low, JSON replies.

Its prompts are files in eval/judge/; `Judge.version` (model, thinking, SHA-256 of the
prompts) goes into every row, and the rows of one results file must share it
(kg.bench.RUN_KEYS). Four prompts, each seeing only what its task needs:

- extract.md (question, answer): what the answer gives as its answer, as `items`, or
  that it `declined`. It sees neither the gold nor the context; the comparison with
  the gold is deterministic (kg.evaluation.compare_set / compare_numeric).
- decline.md (question, answer): for unanswerable questions, whether the answer
  `asserted` an answer to what was asked. A decline or a corrected premise is correct
  even when it explains itself with facts from the data (D33).
- grade.md (question, key points, answer): which gold key points the answer covers
  (sensemaking questions, and gold rows that are not short values).
- faithfulness.md (context, question, answer): the answer's factual claims, each
  supported or not by the context the strategy retrieved. It does not see the gold.

score() turns a strategy's answer into the row's metrics: `scorer` and `correct`
(kg.evaluation.scorer_for), `faithfulness` (the share of supported claims, None
without claims), `citations_in_context` (deterministic: no cited id outside the
context), and the judge's own calls and cost under `judge`, apart from the answer's.
An answer that is exactly "not found in the data" (or graphrag's canned no-data reply)
is a decline without claims: no judge call. A reply that does not parse or does not
fit the schema is asked once more; when that fails too, the row keeps the automatic
`contains` verdict and records the error.

Gemini constrains the reply to a JSON Schema (`response_mime_type` application/json +
`response_json_schema`, https://googleapis.github.io/python-genai/, "JSON Response
Schema"); the prompts describe the fields in words without an example of the output,
as the same page advises.
"""

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path

from kg import evaluation
from kg.retrieval import Answer, _escape, estimate_tokens, llm, prompt
from kg.retrieval.graphrag import NO_DATA_ANSWER, is_not_found

JUDGE_DIR = evaluation.ROOT / "eval" / "judge"
LABELS = JUDGE_DIR / "labels.jsonl"
PROMPTS = ("extract", "decline", "grade", "faithfulness")
THINKING = "low"
# context of the faithfulness judge for graphrag-global/-drift (estimated tokens)
CONTEXT_TOKENS = 24_000
# Judge $ per question (mean, max) for the dry run: extraction or grading plus
# faithfulness. "default": measured on the dev calibration of vector and hybrid
# ($0.0166 and $0.0147 a question, at most $0.0377; D30). Global and DRIFT judge
# longer answers over ~18K / ~24K tokens of evidence: estimated, not measured.
COST_PER_QUESTION = {
    "default": (0.017, 0.038),
    "graphrag-global": (0.036, 0.060),
    "graphrag-drift": (0.050, 0.080),
}

_TEXT = {"type": "string"}
_BOOL = {"type": "boolean"}
SCHEMAS = {
    "extract": {
        "type": "object",
        "properties": {"declined": _BOOL, "items": {"type": "array", "items": _TEXT}},
        "required": ["declined", "items"],
    },
    "decline": {
        "type": "object",
        "properties": {"reason": _TEXT, "asserted": _BOOL},
        "required": ["reason", "asserted"],
    },
    "grade": {
        "type": "object",
        "properties": {
            "key_points": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "index": {"type": "integer"},
                        "reason": _TEXT,
                        "covered": _BOOL,
                    },
                    "required": ["index", "reason", "covered"],
                },
            }
        },
        "required": ["key_points"],
    },
    "faithfulness": {
        "type": "object",
        "properties": {
            "claims": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "claim": _TEXT,
                        "evidence": _TEXT,
                        "supported": _BOOL,
                    },
                    "required": ["claim", "evidence", "supported"],
                },
            }
        },
        "required": ["claims"],
    },
}
FENCE = re.compile(r"^```(?:json)?\s*|\s*```$")


class JudgeError(RuntimeError):
    """No valid reply after the retry; `usage` and `seconds` were still spent."""

    def __init__(self, message: str, usage: llm.Usage, seconds: float) -> None:
        super().__init__(message)
        self.usage, self.seconds = usage, seconds


@dataclass
class Verdict:
    data: dict
    usage: llm.Usage
    seconds: float
    calls: int


def cost_per_question(strategy: str) -> tuple[float, float]:
    return COST_PER_QUESTION.get(strategy, COST_PER_QUESTION["default"])


def parse(text: str) -> dict:
    data = json.loads(FENCE.sub("", (text or "").strip()))
    if not isinstance(data, dict):
        raise ValueError("the reply is not a JSON object")
    return data


def _check_extract(data: dict, n: int = 0) -> None:
    if not isinstance(data["declined"], bool) or not all(
        isinstance(i, str) for i in data["items"]
    ):
        raise ValueError("declined must be a boolean and items strings")


def _check_decline(data: dict, n: int = 0) -> None:
    if not isinstance(data["asserted"], bool) or not isinstance(data["reason"], str):
        raise ValueError("asserted must be a boolean and reason a string")


def _check_grade(data: dict, n: int) -> None:
    points = data["key_points"]
    if [p["index"] for p in points] != list(range(1, n + 1)):
        raise ValueError(
            f"expected key points 1..{n}, got {[p['index'] for p in points]}"
        )
    if not all(isinstance(p["covered"], bool) for p in points):
        raise ValueError("covered must be a boolean")


def _check_faithfulness(data: dict, n: int = 0) -> None:
    for c in data["claims"]:
        if not isinstance(c["claim"], str) or not isinstance(c["supported"], bool):
            raise ValueError("a claim needs `claim` text and a boolean `supported`")
        c.setdefault("evidence", "")


CHECKS = {
    "extract": _check_extract,
    "decline": _check_decline,
    "grade": _check_grade,
    "faithfulness": _check_faithfulness,
}


def _answer_block(text: str) -> str:
    return f"<answer>\n{_escape(text or '')}\n</answer>"


class Judge:
    def __init__(self, generate=None, prompts_dir=JUDGE_DIR) -> None:
        """generate(system, user, schema) -> llm.Generation; default Gemini, thinking
        low, JSON constrained by the schema."""
        self.prompts = {
            name: (prompts_dir / f"{name}.md").read_text(encoding="utf-8")
            for name in PROMPTS
        }
        digest = hashlib.sha256(
            "\n".join(self.prompts[n] for n in PROMPTS).encode()
        ).hexdigest()[:12]
        self.version = f"{llm.GEMINI_MODEL}/{THINKING}/{digest}"
        self._generate = generate or (
            lambda system, user, schema: llm.generate_gemini(
                system, user, THINKING, json_schema=schema
            )
        )

    def ask(self, name: str, user: str, n: int = 0) -> Verdict:
        usage, seconds, error = llm.Usage(), 0.0, None
        for attempt in (1, 2):
            gen = self._generate(self.prompts[name], user, SCHEMAS[name])
            usage, seconds = usage + gen.usage, seconds + gen.seconds
            try:
                data = parse(gen.text)
                CHECKS[name](data, n)
                return Verdict(data, usage, seconds, attempt)
            except (ValueError, KeyError, TypeError) as e:
                error = e
        raise JudgeError(
            f"judge {name}: no valid reply in 2 calls ({error})", usage, seconds
        )

    def extract(self, question: str, answer: str) -> Verdict:
        return self.ask("extract", f"Question: {question}\n\n{_answer_block(answer)}")

    def decline(self, question: str, answer: str) -> Verdict:
        return self.ask("decline", f"Question: {question}\n\n{_answer_block(answer)}")

    def grade(self, question: str, points: list[str], answer: str) -> Verdict:
        listed = "\n".join(f"{i}. {p}" for i, p in enumerate(points, 1))
        user = (
            f"Question: {question}\n\nKey points:\n{listed}\n\n{_answer_block(answer)}"
        )
        return self.ask("grade", user, len(points))

    def faithfulness(self, question: str, context: str, answer: str) -> Verdict:
        user = f"{context}\n\nQuestion: {question}\n\n{_answer_block(answer)}"
        return self.ask("faithfulness", user)


def plain_decline(text: str) -> bool:
    """The answer is only the shared prompt's decline, or graphrag's canned one."""
    t = (text or "").strip().rstrip(".").lower()
    return t in (prompt.NOT_FOUND, NO_DATA_ANSWER.rstrip(".").lower())


def judge_context(answer: Answer, strategy) -> tuple[str, str, int]:
    """(context, source, records left out) for the faithfulness judge: the context the
    answer prompt held, or for graphrag-global/-drift (graphrag's own prompts) the
    records their search read (GraphragSearch.evidence)."""
    if hasattr(strategy, "evidence"):
        text, dropped = strategy.evidence(answer.retrieval, CONTEXT_TOKENS)
        return text, "graphrag records", dropped
    return answer.retrieval.context, "prompt context", 0


def correctness(judge: Judge, question: dict, text: str) -> tuple[dict, list]:
    """({correct, ...details}, verdicts used) for the answer `text`."""
    scorer = evaluation.scorer_for(question)
    if scorer == "key-points":
        points = question["gold_key_points"] or evaluation.row_key_points(
            question["gold_answer"]
        )
        v = judge.grade(question["question"], points, text)
        graded = v.data["key_points"]
        details = evaluation.compare_key_points(
            points,
            [p["covered"] for p in graded],
            question["type"] == "sensemaking",
        )
        return {**details, "reasons": [p["reason"] for p in graded]}, [v]
    if scorer == "decline":
        # wrong only when the answer asserts an answer to what was asked (D33)
        if plain_decline(text):
            return {"correct": True, "declined": True, "reason": "plain decline"}, []
        v = judge.decline(question["question"], text)
        asserted = v.data["asserted"]
        return {
            "correct": not asserted,
            "declined": not asserted,
            "reason": v.data["reason"],
        }, [v]
    verdicts = []
    if plain_decline(text):
        data = {"declined": True, "items": []}
    else:
        v = judge.extract(question["question"], text)
        data, verdicts = v.data, [v]
    if scorer == "numeric":
        details = evaluation.compare_numeric(question["gold_answer"], data["items"])
    else:
        details = evaluation.compare_set(question["gold_answer"], data["items"])
    return {**details, "declined": data["declined"]}, verdicts


def score(judge: Judge, question: dict, answer: Answer, strategy) -> dict:
    """The row's judged metrics (kg.bench.Scorer)."""
    out: dict = {
        "scorer": evaluation.scorer_for(question),
        "correct_contains": evaluation.score(question, answer)["correct"],
        "citations_in_context": not answer.cited_outside_context,
    }
    usage, seconds, calls, errors = llm.Usage(), 0.0, 0, []
    try:
        details, verdicts = correctness(judge, question, answer.text)
        out["correct"] = details.pop("correct")
        out["correctness"] = details
    except JudgeError as e:
        out["scorer"] = "contains"  # the automatic verdict stays (result_row)
        verdicts, errors = [], [str(e)]
        usage, seconds, calls = usage + e.usage, seconds + e.seconds, 2
    context_info = None
    if plain_decline(answer.text):
        out.update(faithfulness=None, claims=[], unsupported_claims=[])
    else:
        context, source, dropped = judge_context(answer, strategy)
        context_info = {
            "source": source,
            "tokens": estimate_tokens(context),
            "dropped": dropped,
        }
        try:
            v = judge.faithfulness(question["question"], context, answer.text)
            claims = v.data["claims"]
            supported = sum(c["supported"] for c in claims)
            out.update(
                faithfulness=round(supported / len(claims), 4) if claims else None,
                claims=claims,
                unsupported_claims=[c["claim"] for c in claims if not c["supported"]],
            )
            verdicts.append(v)
        except JudgeError as e:
            out.update(faithfulness=None, claims=None, unsupported_claims=None)
            errors.append(str(e))
            usage, seconds, calls = usage + e.usage, seconds + e.seconds, calls + 2
    for v in verdicts:
        usage, seconds, calls = usage + v.usage, seconds + v.seconds, calls + v.calls
    out["judge"] = {
        "version": judge.version,
        "calls": calls,
        "prompt_tokens": usage.prompt_tokens,
        "output_tokens": usage.output_tokens,
        "thinking_tokens": usage.thinking_tokens,
        "cost_usd": round(usage.cost_usd("gemini"), 6),
        "seconds": round(seconds, 3),
        "context": context_info,
        "errors": errors,
    }
    return out


# --- sanity check against hand-labelled answers (`kg judge-check`) -----------------

# $ per label (mean, max) for the dry run: one extraction or grading call; one
# faithfulness call over a ~5K-token context
CHECK_COST = {"correctness": (0.004, 0.010), "faithfulness": (0.016, 0.030)}


def load_labels(path: Path = LABELS) -> list[dict]:
    """Hand labels (eval/judge/labels.jsonl): `correctness` labels give an answer and
    whether it is correct; `faithfulness` labels an answer, its context (or
    `context_of` another label) and whether every claim is supported."""
    labels = [json.loads(line) for line in path.read_text().splitlines() if line]
    contexts = {lb["id"]: lb["context"] for lb in labels if "context" in lb}
    for lb in labels:
        if lb["kind"] == "faithfulness":
            lb["context"] = lb.get("context") or contexts[lb["context_of"]]
    return labels


def check_label(judge: Judge, label: dict, question: dict) -> dict:
    """The judge's verdict on one label: `predicted` (None when the judge failed or,
    for faithfulness, found no claims), and the automatic `contains` verdict for
    correctness labels as a baseline."""
    out = {"id": label["id"], "kind": label["kind"], "expected": label["expected"]}
    try:
        if label["kind"] == "correctness":
            details, verdicts = correctness(judge, question, label["answer"])
            out["predicted"] = details.pop("correct")
            out["scorer"] = evaluation.scorer_for(question)
            out["details"] = details
        else:
            v = judge.faithfulness(
                question["question"], label["context"], label["answer"]
            )
            claims = v.data["claims"]
            out["predicted"] = all(c["supported"] for c in claims) if claims else None
            out["details"] = {"claims": claims}
            verdicts = [v]
        usage = sum((v.usage for v in verdicts), llm.Usage())
        out["calls"] = sum(v.calls for v in verdicts)
    except JudgeError as e:
        out.update(predicted=None, error=str(e), calls=2)
        usage = e.usage
    if label["kind"] == "correctness":
        out["contains"] = contains(question, label["answer"])
    out["cost_usd"] = round(usage.cost_usd("gemini"), 6)
    out["agree"] = out["predicted"] == label["expected"]
    return out


def contains(question: dict, text: str) -> bool:
    """The automatic verdict of kg eval on a bare answer text (graphrag's wider
    decline pattern for unanswerable questions)."""
    if not question["gold_answer"]:
        return is_not_found(text)
    return all(
        evaluation.value_present(v, text)
        for v in evaluation.gold_values(question["gold_answer"])
    )


def agreement(results: list[dict], key: str = "predicted") -> dict:
    """Agreement with the labels and Cohen's kappa (binary)."""
    pairs = [(r["expected"], r[key]) for r in results]
    n = len(pairs)
    if not n:
        return {"n": 0}
    agree = sum(e == p for e, p in pairs)
    yes_e = sum(e is True for e, _ in pairs) / n
    yes_p = sum(p is True for _, p in pairs) / n
    chance = yes_e * yes_p + (1 - yes_e) * (1 - yes_p)
    observed = agree / n
    kappa = (observed - chance) / (1 - chance) if chance < 1 else None
    return {
        "n": n,
        "agree": agree,
        "share": round(observed, 3),
        "kappa": None if kappa is None else round(kappa, 3),
        "true_pos": sum(e is True and p is True for e, p in pairs),
        "false_pos": sum(e is False and p is True for e, p in pairs),
        "false_neg": sum(e is True and p is not True for e, p in pairs),
        "true_neg": sum(e is False and p is False for e, p in pairs),
        "no_verdict": sum(p is None for _, p in pairs),
    }
