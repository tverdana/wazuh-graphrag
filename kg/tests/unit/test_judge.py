"""The LLM judge with a fake model: parsing and retries, the correctness scorers,
faithfulness, the graphrag evidence hook, the hand labels and agreement."""

import json

import pytest

from kg import evaluation
from kg import judge as judging
from kg.retrieval import Answer, Item, Retrieval, llm


def question(**overrides) -> dict:
    q = {
        "id": "mh-1",
        "type": "multi-hop",
        "question": "Which teams own the hosts with Credential Access alerts?",
        "gold_cypher": "MATCH ...",
        "gold_entity_ids": ["Team:Infrastructure team", "Team:Web Platform team"],
        "gold_answer": ["Infrastructure team", "Web Platform team"],
        "gold_key_points": [],
        "notes": "n",
    }
    return {**q, **overrides}


class FakeModel:
    """Replies in order; records (system, user, schema)."""

    def __init__(self, *replies: str) -> None:
        self.replies, self.calls = list(replies), []

    def __call__(self, system: str, user: str, schema: dict) -> llm.Generation:
        self.calls.append((system, user, schema))
        return llm.Generation(
            self.replies.pop(0),
            "gemini-4-hydrogen",
            llm.Usage(1000, 40, 60),
            0.2,
            "stop",
        )


USAGE_COST = (1000 * 1.5 + 100 * 7.5) / 1e6  # one fake call


def extract(declined: bool = False, items: list | None = None) -> str:
    return json.dumps({"declined": declined, "items": items or []})


def decline(asserted: bool, reason: str = "r") -> str:
    return json.dumps({"reason": reason, "asserted": asserted})


def answer(text: str, context: str = "<context>c</context>", outside=()) -> Answer:
    items = [Item("team/x", "team", ["Team:Infrastructure team"], 1.0, "x", 5)]
    run = Retrieval("q", "vector", context, items, [], 5, 0.1)
    return Answer(
        "q", "vector", "gemini", "m", text, [], list(outside), False, run,
        llm.Usage(), "stop", {"retrieve_s": 0.1, "generate_s": 0.1, "total_s": 0.2},
    )  # fmt: skip


def test_prompts_are_files_and_the_version_pins_them(tmp_path) -> None:
    judge = judging.Judge(FakeModel())
    assert set(judge.prompts) == {"extract", "decline", "grade", "faithfulness"}
    assert judge.version.startswith("gemini-4-hydrogen/low/")
    for name in judging.PROMPTS:
        (tmp_path / f"{name}.md").write_text(judge.prompts[name])
    assert judging.Judge(FakeModel(), tmp_path).version == judge.version
    (tmp_path / "grade.md").write_text(judge.prompts["grade"] + " Be strict.")
    assert judging.Judge(FakeModel(), tmp_path).version != judge.version
    # the schema is passed to the model, not written into the prompt (SDK advice)
    assert all("{" not in text for text in judge.prompts.values())


def test_ask_parses_fenced_json_and_retries_once() -> None:
    model = FakeModel("not json", "```json\n" + extract(items=["a"]) + "\n```")
    v = judging.Judge(model).extract("Q?", "a <b>")
    assert v.data == {"declined": False, "items": ["a"]} and v.calls == 2
    assert v.usage.prompt_tokens == 2000
    assert model.calls[0][2] == judging.SCHEMAS["extract"]
    assert "<answer>\na &lt;b&gt;\n</answer>" in model.calls[0][1]  # escaped
    with pytest.raises(judging.JudgeError, match="no valid reply in 2 calls") as e:
        judging.Judge(FakeModel('{"items": []}', "[]")).extract("Q?", "a")
    assert e.value.usage.prompt_tokens == 2000  # the failed calls still cost
    grade = json.dumps({"key_points": [{"index": 2, "reason": "", "covered": True}]})
    with pytest.raises(judging.JudgeError, match=r"expected key points 1\.\.1"):
        judging.Judge(FakeModel(grade, grade)).grade("Q?", ["p"], "a")


@pytest.mark.parametrize(
    ("q", "reply", "correct", "scorer"),
    [
        (question(), extract(items=["Infrastructure team", "Web Platform team"]), True, "set"),
        (question(), extract(items=["Infrastructure team"]), False, "set"),
        (question(), extract(items=["Infrastructure team", "Web Platform team", "Database team"]), False, "set"),
        (question(gold_answer=[735]), extract(items=["735"]), True, "numeric"),
        (question(gold_answer=[735]), extract(items=["492 + 55 + 45 + 143 = 735"]), True, "numeric"),
        (question(gold_answer=[735]), extract(items=["592"]), False, "numeric"),
        (question(type="unanswerable", gold_answer=[]), decline(False), True, "decline"),
        (question(type="unanswerable", gold_answer=[]), decline(True), False, "decline"),
    ],
)  # fmt: skip
def test_correctness_scorers(q, reply, correct, scorer) -> None:
    details, verdicts = judging.correctness(judging.Judge(FakeModel(reply)), q, "text")
    assert details["correct"] is correct and len(verdicts) == 1
    assert evaluation.scorer_for(q) == scorer


def test_plain_declines_need_no_call() -> None:
    model = FakeModel()
    un = question(type="unanswerable", gold_answer=[])
    for text in ("not found in the data", "  Not found in the data.\n"):
        details, verdicts = judging.correctness(judging.Judge(model), un, text)
        assert details == {"correct": True, "declined": True, "reason": "plain decline"}
        assert verdicts == []
    gr = "I am sorry but I am unable to answer this question given the provided data."
    assert judging.plain_decline(gr) and not judging.plain_decline("not found: X")
    details, _ = judging.correctness(judging.Judge(model), question(), gr)
    assert (
        details["correct"] is False and details["missing"] == question()["gold_answer"]
    )
    assert model.calls == []


def test_decline_is_wrong_only_when_the_answer_asserts_an_answer() -> None:
    un = question(type="unanswerable", gold_answer=[])
    explained = "No host lab-mail-01 exists; the Database team owns lab-db-01."
    model = FakeModel(
        decline(False, "no host exists"), decline(True, "'Database team'")
    )
    judge = judging.Judge(model)
    details, verdicts = judging.correctness(judge, un, explained)
    assert details == {"correct": True, "declined": True, "reason": "no host exists"}
    assert len(verdicts) == 1 and model.calls[0][2] == judging.SCHEMAS["decline"]
    assert "<answer>\nNo host lab-mail-01 exists" in model.calls[0][1]
    details, _ = judging.correctness(judge, un, "Probably the Database team.")
    assert details["correct"] is False and details["declined"] is False
    with pytest.raises(judging.JudgeError):
        judging.Judge(FakeModel('{"reason": "r"}', "[]")).decline("Q?", "a")


def test_key_points_for_sensemaking() -> None:
    sm = question(id="sm-1", type="sensemaking", gold_key_points=["a", "b", "c", "d"])

    def graded(covered):
        return json.dumps(
            {
                "key_points": [
                    {"index": i, "reason": "r", "covered": c}
                    for i, c in enumerate(covered, 1)
                ]
            }
        )

    model = FakeModel(
        graded([True, True, True, False]), graded([True, True, False, False])
    )
    judge = judging.Judge(model)
    details, _ = judging.correctness(judge, sm, "answer")
    assert (
        details["correct"] and details["share"] == 0.75 and details["missed"] == ["d"]
    )
    assert "1. a\n2. b\n3. c\n4. d" in model.calls[0][1]
    details, _ = judging.correctness(judge, sm, "answer")
    assert not details["correct"] and details["covered"] == 2


def test_score_row_fields_and_cost() -> None:
    claims = {"claims": [
        {"claim": "Infrastructure team owns lab-jump-01", "evidence": "host/lab-jump-01", "supported": True},
        {"claim": "Web Platform team owns lab-db-01", "evidence": "", "supported": False},
    ]}  # fmt: skip
    model = FakeModel(extract(items=["Infrastructure team"]), json.dumps(claims))
    a = answer("The Infrastructure team [Team:Infrastructure team].", outside=["X:1"])
    row = judging.score(judging.Judge(model), question(), a, object())
    assert row["scorer"] == "set" and row["correct"] is False
    assert row["correctness"]["missing"] == ["Web Platform team"]
    assert row["correct_contains"] is False and row["citations_in_context"] is False
    assert row["faithfulness"] == 0.5
    assert row["unsupported_claims"] == ["Web Platform team owns lab-db-01"]
    j = row["judge"]
    assert j["calls"] == 2 and j["cost_usd"] == pytest.approx(2 * USAGE_COST, abs=1e-6)
    assert j["context"] == {"source": "prompt context", "tokens": 7, "dropped": 0}
    assert model.calls[1][1].startswith("<context>c</context>\n\nQuestion: ")


def test_score_without_claims_or_with_a_failing_judge() -> None:
    model = FakeModel()
    un = question(type="unanswerable", gold_answer=[], gold_entity_ids=[])
    row = judging.score(judging.Judge(model), un, answer("not found in the data"), None)
    assert row["correct"] and row["faithfulness"] is None and row["judge"]["calls"] == 0
    assert model.calls == []
    bad = FakeModel("x", "y", "z", "w")
    a = answer("Infrastructure team and Web Platform team")
    row = judging.score(judging.Judge(bad), question(), a, None)
    assert row["scorer"] == "contains" and "correct" not in row  # result_row's verdict
    assert row["faithfulness"] is None and len(row["judge"]["errors"]) == 2
    assert row["judge"]["calls"] == 4
    assert row["judge"]["cost_usd"] == pytest.approx(4 * USAGE_COST, abs=1e-6)


def test_graphrag_search_strategies_give_their_own_evidence() -> None:
    class Search:
        def evidence(self, retrieval, budget):
            assert budget == judging.CONTEXT_TOKENS
            return "<context>reports</context>", 3

    text, source, dropped = judging.judge_context(answer("x"), Search())
    assert (text, source, dropped) == (
        "<context>reports</context>",
        "graphrag records",
        3,
    )
    assert judging.cost_per_question("graphrag-drift") > judging.cost_per_question(
        "vector"
    )


def test_agreement_and_kappa() -> None:
    results = [
        {"expected": True, "predicted": True},
        {"expected": True, "predicted": False},
        {"expected": False, "predicted": False},
        {"expected": False, "predicted": None},
    ]
    a = judging.agreement(results)
    assert (a["agree"], a["false_neg"], a["true_neg"], a["no_verdict"]) == (2, 1, 1, 1)
    # observed 0.5; chance: 0.5 * 0.25 + 0.5 * 0.75 = 0.5 -> kappa 0
    assert a["kappa"] == 0.0
    assert judging.agreement([])["n"] == 0


def test_hand_labels_are_well_formed() -> None:
    labels = judging.load_labels()
    dev = {q["id"]: q for q in evaluation.load_questions(evaluation.SPLITS["dev"])}
    assert len({lb["id"] for lb in labels}) == len(labels)
    for lb in labels:
        assert lb["question_id"] in dev and isinstance(lb["expected"], bool), lb["id"]
        assert lb["kind"] in ("correctness", "faithfulness") and lb["note"]
        if lb["kind"] == "faithfulness":
            assert lb["context"].startswith("<context>")
    kinds = {
        k: [lb for lb in labels if lb["kind"] == k]
        for k in ("correctness", "faithfulness")
    }
    assert len(kinds["correctness"]) >= 50 and len(kinds["faithfulness"]) >= 10
    assert {lb["expected"] for lb in kinds["faithfulness"]} == {True, False}
    assert any(dev[lb["question_id"]]["type"] == "sensemaking" for lb in labels)


def test_check_label_compares_with_the_label_and_contains() -> None:
    lb = {"id": "c-x", "kind": "correctness", "question_id": "mh-1",
          "answer": "Infrastructure team, Web Platform team and Database team", "expected": False}  # fmt: skip
    model = FakeModel(
        extract(items=["Infrastructure team", "Web Platform team", "Database team"])
    )
    r = judging.check_label(judging.Judge(model), lb, question())
    assert r["predicted"] is False and r["agree"] and r["contains"] is True
    assert r["details"]["extra"] == ["Database team"]
    fl = {"id": "f-x", "kind": "faithfulness", "question_id": "mh-1", "answer": "a",
          "context": "<context/>", "expected": False}  # fmt: skip
    claims = {"claims": [{"claim": "a", "evidence": "", "supported": False}]}
    r = judging.check_label(
        judging.Judge(FakeModel(json.dumps(claims))), fl, question()
    )
    assert r["predicted"] is False and r["agree"] and "contains" not in r


def test_judge_model_sets_thinking_price_and_the_call(monkeypatch) -> None:
    from types import SimpleNamespace

    from google import genai

    lite = judging.Judge(FakeModel(), model="gemini-3.1-flash-lite")
    assert lite.version.startswith("gemini-3.1-flash-lite/minimal/")
    assert lite.cost(llm.Usage(1_000_000, 500_000, 500_000)) == pytest.approx(1.75)
    assert judging.price_scale("gemini-4-hydrogen") == 1.0
    assert judging.price_scale("gemini-3.1-flash-lite") == pytest.approx(0.2)
    assert judging.cost_per_question("vector", "gemini-3.1-flash-lite") == (
        pytest.approx(0.017 * 0.2),
        pytest.approx(0.038 * 0.2),
    )
    seen = {}

    class Models:
        def generate_content(self, model, contents, config):
            seen.update(model=model, contents=contents, config=config)
            meta = SimpleNamespace(
                prompt_token_count=900,
                candidates_token_count=30,
                thoughts_token_count=0,
            )
            return SimpleNamespace(text="{}", usage_metadata=meta, candidates=[])

    monkeypatch.setattr(genai, "Client", lambda **kw: SimpleNamespace(models=Models()))
    monkeypatch.setattr(llm, "gemini_api_key", lambda: "test-key")
    gen = judging.generate_gemini(
        "gemini-3.1-flash-lite", "minimal", "sys", "user", judging.SCHEMAS["decline"]
    )
    assert seen["model"] == "gemini-3.1-flash-lite" and seen["contents"] == "user"
    assert seen["config"].thinking_config.thinking_level.value == "MINIMAL"
    assert seen["config"].response_json_schema == judging.SCHEMAS["decline"]
    assert gen.model == "gemini-3.1-flash-lite" and gen.usage.prompt_tokens == 900
