"""Question sets: schema, splits and freezing, gold from Cypher (fake graph),
scoring; the dev set."""

import json

import pytest

from kg import evaluation
from kg.retrieval import Answer, Item, Retrieval, llm

DEV = evaluation.SPLITS["dev"]


def question(**overrides) -> dict:
    q = {
        "id": "sh-1",
        "type": "single-hop",
        "question": "Which team owns the host lab-db-01?",
        "gold_cypher": "MATCH ... RETURN ...",
        "gold_entity_ids": [],
        "gold_answer": [],
        "gold_key_points": [],
        "notes": "Host -> Team.",
    }
    return {**q, **overrides}


class GoldGraph:
    def __init__(self, rows: list[dict], nodes: set[str]) -> None:
        self.rows, self.nodes = rows, nodes

    def query(self, cypher: str, params=None) -> list[dict]:
        if cypher.startswith("MATCH (n:"):
            label = cypher.split("(n:")[1].split(" ")[0]
            return [{"n": int(f"{label}:{params['id']}" in self.nodes)}]
        return self.rows


def test_load_questions_checks_keys_types_and_ids(tmp_path) -> None:
    path = tmp_path / "q.jsonl"
    path.write_text(
        json.dumps(question()) + "\n\n" + json.dumps(question(id="sh-2")) + "\n"
    )
    assert [q["id"] for q in evaluation.load_questions(path)] == ["sh-1", "sh-2"]
    for bad, error in [
        ({**question(), "extra": 1}, "keys must be"),
        (question(type="trivia"), "not in"),
    ]:
        path.write_text(json.dumps(bad) + "\n")
        with pytest.raises(evaluation.QuestionError, match=error):
            evaluation.load_questions(path)
    path.write_text((json.dumps(question()) + "\n") * 2)
    with pytest.raises(evaluation.QuestionError, match="duplicate ids"):
        evaluation.load_questions(path)


def test_gold_from_rows() -> None:
    graph = GoldGraph(
        [
            {"answer": ["lab-jump-01", "Infrastructure team"], "entity_ids": ["Host:lab-jump-01", "Rule:5404"]},
            {"answer": ["lab-web-01", "Web Platform team"], "entity_ids": ["Host:lab-web-01", "Rule:5404"]},
        ],
        {"Host:lab-jump-01", "Host:lab-web-01", "Rule:5404"},
    )  # fmt: skip
    answer, ids = evaluation.compute_gold(graph, question(type="multi-hop"))
    assert answer == [
        ["lab-jump-01", "Infrastructure team"],
        ["lab-web-01", "Web Platform team"],
    ]
    assert ids == ["Host:lab-jump-01", "Host:lab-web-01", "Rule:5404"]


def test_gold_is_checked() -> None:
    good = [{"answer": "x", "entity_ids": ["Host:a"]}]
    with pytest.raises(evaluation.QuestionError, match="`answer` and `entity_ids`"):
        evaluation.compute_gold(GoldGraph([{"answer": "x"}], set()), question())
    with pytest.raises(evaluation.QuestionError, match="is not a node"):
        evaluation.compute_gold(GoldGraph(good, set()), question())
    with pytest.raises(evaluation.QuestionError, match="unanswerable, but"):
        evaluation.compute_gold(
            GoldGraph(good, {"Host:a"}), question(type="unanswerable")
        )
    with pytest.raises(evaluation.QuestionError, match="returned no rows"):
        evaluation.compute_gold(GoldGraph([], set()), question())
    assert evaluation.compute_gold(
        GoldGraph([], set()), question(type="unanswerable")
    ) == ([], [])


class CardGraph:
    """Cards describe `described`; `cards` = number of Card nodes."""

    def __init__(self, described: set[str], cards: int = 111) -> None:
        self.described, self.cards = described, cards
        self.labels: list[str] = []

    def query(self, cypher: str, params=None) -> list[dict]:
        if cypher.startswith("MATCH (c:Card)"):
            return [{"n": self.cards}]
        label = cypher.split("MATCH (n:")[1].split(" ")[0]
        self.labels.append(label)
        return [
            {"id": i} for i in params["ids"] if f"{label}:{i}" not in self.described
        ]


def test_gold_entities_need_a_card() -> None:
    q = question(
        gold_entity_ids=["Rule:5712", "Tactic:TA0006", "Technique:T1003"],
        gold_answer=["TA0006"],
    )
    graph = CardGraph({"Rule:5712", "Tactic:TA0006"})
    assert evaluation.undescribed(graph, q) == ["Technique:T1003"]
    assert graph.labels == ["Rule", "Tactic", "Technique"]  # one query per label
    assert evaluation.undescribed(graph, question(type="unanswerable")) == []
    with pytest.raises(evaluation.QuestionError, match="no Card layer"):
        evaluation.undescribed(CardGraph(set(), cards=0), q)


@pytest.mark.parametrize(
    ("value", "text", "present"),
    [
        ("T1110", "It detects T1110 Brute Force.", True),
        ("T1110", "Only T1110.001 here.", False),
        ("735", "A total of 735 alerts.", True),
        ("735", "7350 alerts", False),
        ("lab-web-01", "`lab-web-01`.", True),
        ("lab-web-01", "lab-web-012", False),
        ("Database team", "the **database team** [Team:Database team]", True),
        ("19009", "rule 19009 fired", True),
    ],
)
def test_value_present(value, text, present) -> None:
    assert evaluation.value_present(value, text) is present


def answer(text: str, items: list[Item], not_found: bool = False) -> Answer:
    run = Retrieval("q", "vector", "", items, [], 100, 0.1)
    return Answer(
        "q", "vector", "gemini", "m", text, [], [], not_found, run,
        llm.Usage(1000, 10, 20), "stop", {"retrieve_s": 0.1, "generate_s": 1.0, "total_s": 1.1},
    )  # fmt: skip


def test_score_answerable_and_unanswerable() -> None:
    items = [
        Item(
            "host/lab-db-01",
            "host",
            ["Host:lab-db-01", "Team:Database team"],
            0.9,
            "x",
            10,
        )
    ]
    q = question(
        gold_answer=["Database team"],
        gold_entity_ids=["Host:lab-db-01", "Team:Database team", "Agent:002"],
    )
    s = evaluation.score(q, answer("The Database team [Team:Database team]", items))
    assert s["correct"] and s["k"] == 1
    assert s["recall_at_k"] == pytest.approx(2 / 3) and s["gold_entities_missed"] == [
        "Agent:002"
    ]
    assert not evaluation.score(q, answer("not found in the data", items, True))[
        "correct"
    ]
    un = question(type="unanswerable")
    assert evaluation.score(un, answer("not found in the data", items, True))["correct"]
    assert not evaluation.score(un, answer("Infrastructure team", items))["correct"]
    assert evaluation.score(un, answer("x", items))["recall_at_k"] is None


def test_list_answers_need_every_value() -> None:
    q = question(gold_answer=[[19009, 441]], gold_entity_ids=["Rule:19009"])
    s = evaluation.score(q, answer("rule 19009 with 265 alerts", []))
    assert not s["correct"] and s["missing_values"] == ["441"]


def test_result_row_and_summary() -> None:
    q = question(gold_answer=["Database team"], gold_entity_ids=["Team:Database team"])
    row = evaluation.result_row(q, answer("Database team", []))
    assert row["tokens"] == {
        "prompt": 1000,
        "output": 10,
        "thinking": 20,
        "total": 1030,
        "retrieval": 0,
    }
    assert row["cost_usd"] == pytest.approx((1000 * 1.5 + 30 * 7.5) / 1e6, abs=1e-6)
    summary = evaluation.summary(
        [row, {**row, "correct": False, "recall_at_k": 1.0, "k": 4}]
    )
    assert summary["correct"] == 1 and summary["correct_by_type"] == {
        "single-hop": "1/2"
    }
    assert summary["mean_recall_at_k"] == 0.5 and summary["tokens"] == 2060
    assert summary["mean_k"] == (row["k"] + 4) / 2


def test_schema_problems() -> None:
    assert evaluation.schema_problems([question()]) == []
    sm = question(id="sm-1", type="sensemaking", gold_key_points=["SSH brute force"])
    assert evaluation.schema_problems([sm]) == []
    # a teammate's numbered question keeps its number, whatever its type
    numbered = [question(id="t-07"), question(id="t-22", type="unanswerable")]
    assert evaluation.schema_problems(numbered) == []
    problems = evaluation.schema_problems(
        [
            question(id="x-1"),
            question(id="t-7"),
            question(id="sh-2", notes=" "),
            question(id="sm-2", type="sensemaking"),
            question(id="sh-3", gold_key_points=["a point"]),
            question(id="sh-4", gold_key_points="a point"),
        ]
    )
    assert problems == [
        "x-1: a single-hop id starts with sh-",
        "t-7: a single-hop id starts with sh-",
        "sh-2: empty notes",
        "sm-2: gold_key_points are required for sensemaking questions and empty "
        "for every other type",
        "sh-3: gold_key_points are required for sensemaking questions and empty "
        "for every other type",
        "sh-4: gold_key_points must be a list of strings",
    ]


def test_leaks_between_dev_and_test() -> None:
    dev = [question(), question(id="mh-1", question="Which  teams own X?")]
    test = [
        question(id="sh-1", question="other"),  # same id
        question(id="mh-7", question="which teams own x?"),  # same text
        question(id="sh-8", question="new"),
    ]
    assert evaluation.leaks(dev, test) == ["sh-1", "mh-7"]


def test_freeze_and_check_frozen(monkeypatch, tmp_path) -> None:
    test = tmp_path / "test.jsonl"
    manifest = tmp_path / "test.manifest.json"
    monkeypatch.setitem(evaluation.SPLITS, "test", test)
    test.write_text("")
    with pytest.raises(evaluation.QuestionError, match="nothing to freeze"):
        evaluation.freeze(test, manifest)
    test.write_text(evaluation.dumps_questions([question()]))
    with pytest.raises(evaluation.QuestionError, match="run `kg gold` first"):
        evaluation.freeze(test, manifest)
    with pytest.raises(evaluation.QuestionError, match="is not frozen"):
        evaluation.check_frozen(test, manifest)
    gold = question(gold_answer=["Database team"])
    test.write_text(evaluation.dumps_questions([gold]))
    doc = evaluation.freeze(test, manifest)
    assert doc["questions"] == 1 and doc["by_type"]["single-hop"] == 1
    assert json.loads(manifest.read_text())["sha256"] == evaluation.sha256_file(test)
    evaluation.check_frozen(test, manifest)  # matches
    evaluation.check_frozen(DEV, manifest)  # dev is never frozen
    test.write_text(evaluation.dumps_questions([gold, question(id="sh-2")]))
    with pytest.raises(evaluation.QuestionError, match="changed after it was frozen"):
        evaluation.check_frozen(test, manifest)


def test_dev_set_is_the_template() -> None:
    questions = evaluation.load_questions(DEV)
    assert len(questions) == 12
    assert evaluation.by_type(questions) == dict.fromkeys(evaluation.TYPES, 2)
    assert evaluation.schema_problems(questions) == []
    for q in questions:
        assert ("answer" in q["gold_cypher"]) and ("entity_ids" in q["gold_cypher"])
        assert bool(q["gold_answer"]) == (q["type"] != "unanswerable"), q["id"]
    assert DEV.read_text(encoding="utf-8") == evaluation.dumps_questions(questions)
    test = evaluation.load_questions(evaluation.SPLITS["test"])
    assert evaluation.leaks(questions, test) == []


def test_scorer_for_each_gold_shape() -> None:
    assert evaluation.scorer_for(question(gold_answer=["Database team"])) == "set"
    assert evaluation.scorer_for(question(gold_answer=[["lab-web-01", "Web"]])) == "set"
    assert evaluation.scorer_for(question(gold_answer=[735])) == "numeric"
    assert evaluation.scorer_for(question(gold_answer=[[19009, 441]])) == "set"
    assert evaluation.scorer_for(question(gold_answer=[True])) == "key-points"
    assert evaluation.scorer_for(question(gold_answer=["x" * 81])) == "key-points"
    assert evaluation.scorer_for(question(type="unanswerable")) == "decline"
    sm = question(type="sensemaking", gold_answer=[["T1110", 37]])
    assert evaluation.scorer_for(sm) == "key-points"


def test_compare_set_is_exact_on_rows_and_items() -> None:
    gold = [["lab-jump-01", "Infrastructure team"], ["lab-web-01", "Web Platform team"]]
    ok = evaluation.compare_set(
        gold,
        [
            "lab-web-01, owned by the Web Platform team",
            "lab-jump-01 (Infrastructure team)",
        ],
    )
    assert ok["correct"] and ok["matched"] == 2 and ok["extra"] == []
    swapped = evaluation.compare_set(
        gold, ["lab-web-01: Infrastructure team", "lab-jump-01: Web Platform team"]
    )
    assert not swapped["correct"] and swapped["missing"] == gold
    techniques = ["T1110", "T1110.001"]
    assert not evaluation.compare_set(techniques, ["T1110.001"])["correct"]
    extra = evaluation.compare_set(techniques, ["T1110", "T1110.001", "T1078"])
    assert not extra["correct"] and extra["extra"] == ["T1078"]
    assert evaluation.compare_set([[19009, 441]], ["rule 19009, 441 alerts"])["correct"]
    assert not evaluation.compare_set([[19009, 441]], ["rule 19009, 353 alerts"])[
        "correct"
    ]


@pytest.mark.parametrize(
    ("item", "number"),
    [
        ("735", 735.0),
        ("735 alerts", 735.0),
        ("1,234 alerts", 1234.0),
        ("492 + 55 + 45 + 143 = 735", 735.0),
        ("lab-web-01", None),
        ("T1110", None),
        ("about 7.5", 7.5),
    ],
)
def test_item_number(item, number) -> None:
    assert evaluation.item_number(item) == number


def test_compare_numeric_needs_one_matching_number() -> None:
    assert evaluation.compare_numeric([735], ["735"])["correct"]
    assert not evaluation.compare_numeric([735], ["592"])["correct"]
    assert not evaluation.compare_numeric([735], ["735", "592"])["correct"]
    assert not evaluation.compare_numeric([735], [])["correct"]


def test_compare_key_points_thresholds() -> None:
    points = ["a", "b", "c", "d"]
    assert evaluation.compare_key_points(points, [True, True, True, False], True)[
        "correct"
    ]
    assert not evaluation.compare_key_points(points, [True, True, False, False], True)[
        "correct"
    ]
    # key points derived from gold rows: every row is needed
    assert not evaluation.compare_key_points(points, [True] * 3 + [False], False)[
        "correct"
    ]
    assert evaluation.row_key_points([["lab-web-01", 29], "x"]) == [
        "lab-web-01; 29",
        "x",
    ]


def test_precision_at_k_counts_items_with_a_gold_entity() -> None:
    items = [
        Item("a", "host", ["Host:lab-db-01"], 0.9, "x", 10),
        Item("b", "rule", ["Rule:1"], 0.8, "x", 10),
        Item("c", "rule", ["Rule:2", "Team:Database team"], 0.7, "x", 10),
        Item("d", "rule", ["Rule:3"], 0.6, "x", 10),
    ]
    q = question(
        gold_answer=["Database team"],
        gold_entity_ids=["Host:lab-db-01", "Team:Database team"],
    )
    s = evaluation.score(q, answer("Database team", items))
    assert s["precision_at_k"] == 0.5 and s["recall_at_k"] == 1.0
    assert (
        evaluation.score(question(type="unanswerable"), answer("x", items))[
            "precision_at_k"
        ]
        is None
    )
    assert evaluation.score(q, answer("x", []))["precision_at_k"] is None
