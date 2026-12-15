"""RAG vs GraphRAG page: quotes, checks of the hand-written notes, the real rows."""

import dataclasses

import pytest

from kg import report, results
from kg.analysis import compare
from kg.bench import BenchError
from kg.report import DASH


@pytest.fixture(scope="module")
def runs():
    return report.load_runs(compare.BENCH)


@pytest.fixture(scope="module")
def flips(runs):
    return results.review_flips(compare.BENCH / "REVIEW.md", runs)


@pytest.fixture(scope="module")
def cards():
    return compare.load_cards()


def rows(runs, label, qid):
    run = next(r for r in runs if r.label == label)
    return next(r for r in run.rows if r["id"] == qid)


def test_excerpt_is_verbatim_and_in_order():
    answer = "Only web had alerts, via rule 5712."
    assert compare.excerpt(answer, ("Only web", "rule 5712")) == "Only web … rule 5712"
    for pieces in (("only web",), ("rule 5712", "Only web")):
        with pytest.raises(BenchError, match="verbatim"):
            compare.excerpt(answer, pieces)


def test_relations_of_paths_and_queries():
    assert compare.relations("(a)<-[:RAISED_ON]-(b)-[r:DETECTS]->(c)") == {
        "RAISED_ON",
        "DETECTS",
    }
    assert compare.relations("no relationships, only [1, 2]") == set()


def test_gold_and_verdict():
    assert compare.gold({"gold_answer": []}) == "no answer in the data"
    assert compare.gold({"gold_answer": [510, 40112]}) == "510, 40112"
    assert (
        compare.gold({"gold_answer": [["ip", "host"], ["b", "c"]]}) == "ip, host; b, c"
    )
    assert compare.verdict(None) == DASH
    assert compare.verdict({"correct": False}) == "wrong"


@pytest.mark.parametrize(
    ("qid", "change", "problem"),
    [
        ("t-02", {"better": "tie"}, "does not fit"),
        ("un-3", {"better": "hybrid"}, "does not fit"),
        ("t-02", {"had": ("activity/lab-jump-01/2026-11-18",)}, "did not retrieve"),
        ("un-3", {"lacked": ("host/lab-backup-01",)}, "did retrieve"),
        ("t-02", {"lacked": ("host/no-such-host",)}, "no card"),
        ("t-16", {"unsaid": ("Brute Force",)}, "contains"),
        ("t-02", {"hybrid_lacked": ("Technique:T1110",)}, "had facts"),
        ("t-02", {"path": ("(Host)-[:OWNED_BY]->(Team)",)}, "the path names"),
    ],
)
def test_a_wrong_note_stops_the_build(runs, cards, qid, change, problem):
    note = dataclasses.replace(compare.NOTES[qid], **change)
    vector, hybrid = rows(runs, "vector", qid), rows(runs, "hybrid", qid)
    compare.check(qid, compare.NOTES[qid], vector, hybrid, cards)
    with pytest.raises(BenchError, match=problem):
        compare.check(qid, note, vector, hybrid, cards)


def test_page_has_the_five_questions_and_every_strategy(runs, flips, cards):
    page = compare.render(runs, flips, cards)
    assert page == compare.render(runs, flips, cards)
    assert list(compare.NOTES) == ["t-02", "mh-4", "t-16", "cg-3", "un-3"]
    for label in ("vector", "hybrid"):
        for qid in compare.NOTES:
            assert rows(runs, label, qid)["question"] in page
    verdicts = {
        line.split(" | ")[0].strip("| "): line.strip("| ").split(" | ")[1:]
        for line in page.split("## Verdicts of every strategy")[1].splitlines()
        if line.startswith("| ")
    }
    assert verdicts["vector"] == ["wrong"] * 4 + ["right", "15/35"]
    assert verdicts["hybrid"] == ["right"] * 5 + ["28/35"]
    assert verdicts["graphrag-drift"][3:] == [DASH, DASH, "8/20"]
    assert len(verdicts) == len(runs) + 1  # and the header


def test_cells_are_short_enough_for_a_slide(runs):
    for qid, note in compare.NOTES.items():
        vector, hybrid = rows(runs, "vector", qid), rows(runs, "hybrid", qid)
        for text in (
            compare.excerpt(vector["answer"], note.vector),
            compare.excerpt(hybrid["answer"], note.hybrid),
            note.why,
        ):
            assert len(text.split()) <= 30, (qid, text)


def test_a_missing_row_is_an_error(runs, flips, cards):
    short = [
        dataclasses.replace(r, rows=[x for x in r.rows if x["id"] != "mh-4"])
        if r.label == "vector"
        else r
        for r in runs
    ]
    with pytest.raises(BenchError, match="no vector row for mh-4"):
        compare.render(short, flips, cards)


def test_committed_page_is_current(runs, flips, cards):
    assert compare.DOC.read_text(encoding="utf-8") == compare.render(runs, flips, cards)
