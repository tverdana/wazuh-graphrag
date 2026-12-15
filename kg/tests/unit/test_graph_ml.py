"""kg analysis graph-ml: scores, leave-one-out, predictions and page on a tiny graph."""

import copy
import json
import math

import pytest

pytest.importorskip("networkx", reason="the `analysis` extra: uv sync --extra analysis")

from kg import cli
from kg.analysis import HEIGHT, WIDTH, graph_ml
from kg.etl import LoadError


def technique(tid: str, rules: list, parents=(), tactics=("Impact",)) -> dict:
    return {
        "id": tid,
        "name": f"name {tid}",
        "parents": list(parents),
        "subtechniques": 0,
        "tactics": list(tactics),
        "rules": rules,
    }


@pytest.fixture
def data() -> dict:
    """ssh lists rules 1, 2, 3 and T1; fim lists rule 4 and T9, which no rule detects.

    T2 is detected by 2 and 3 (listed by ssh), T3 by 3 and 5, T4 by 6 and T5 by 7,
    both under rule 60; T1.1 is a sub-technique of the covered T1."""
    return {
        "runbooks": [
            {"id": "runbooks/empty", "title": "Empty"},
            {"id": "runbooks/fim", "title": "FIM"},
            {"id": "runbooks/ssh", "title": "SSH"},
        ],
        "covers_rule": [
            ["runbooks/fim", 4],
            ["runbooks/ssh", 1],
            ["runbooks/ssh", 2],
            ["runbooks/ssh", 3],
        ],
        "covers_technique": [["runbooks/fim", "T9"], ["runbooks/ssh", "T1"]],
        "techniques": [
            technique("T1", [1, 2, 8], tactics=("Credential Access",)),
            technique("T1.1", [2], parents=["T1"]),
            technique("T2", [2, 3]),
            technique("T3", [3, 5]),
            technique("T4", [6]),
            technique("T5", [7]),
            technique("T9", []),
        ],
        "child_of": [[6, 60], [7, 60], [9, 60]],
        "alerts": [
            {"host": "db", "rule": 8, "alerts": 4},
            {"host": "web", "rule": 1, "alerts": 5},
            {"host": "web", "rule": 2, "alerts": 10},
            {"host": "web", "rule": 3, "alerts": 1},
            {"host": "web", "rule": 5, "alerts": 2},
            {"host": "web", "rule": 6, "alerts": 3},
            {"host": "web", "rule": 7, "alerts": 2},
            {"host": "web", "rule": 9, "alerts": 6},
        ],
        "hosts": [
            {"id": "db", "criticality": "high", "team": "DB"},
            {"id": "web", "criticality": "high", "team": "Web"},
        ],
        "counts": {"techniques": 10, "rules": 100},
        "rules": [
            {"id": i, "level": 12 if i == 8 else 5, "description": f"rule {i}."}
            for i in (1, 2, 3, 4, 5, 6, 7, 8, 9, 60)
        ],
        "finding": [
            {"technique": "T2", "alerts": 11},
            {"technique": "T3", "alerts": 3},
            {"technique": "T4", "alerts": 3},
            {"technique": "T5", "alerts": 2},
        ],
    }


def test_scores_by_hand(data):
    graph = graph_ml.coverage_graph(data)
    cn, aa, ra = (
        graph_ml.scores(graph, "runbooks/ssh", "Technique", s) for s in graph_ml.SCORERS
    )
    # rule 2: T1, T1.1, T2 + ssh = degree 4; rule 3: T2, T3 + ssh = degree 3
    assert cn == {"T1.1": 1, "T2": 2, "T3": 1}  # T1 is declared, not a candidate
    assert aa["T2"] == pytest.approx(1 / math.log(4) + 1 / math.log(3))
    assert ra["T3"] == pytest.approx(1 / 3)


@pytest.mark.parametrize(
    ("scored", "target", "expected"),
    [
        ({"a": 2, "b": 1}, "a", 1),
        ({"a": 1, "b": 1, "c": 3}, "a", 2.5),  # tied at ranks 2 and 3
        ({"a": 1, "b": 1}, "z", 6.5),  # the 8 zero scores share ranks 3 to 10
    ],
)
def test_rank_shares_the_mean_of_ties(scored, target, expected):
    assert graph_ml.rank(scored, target, 10) == expected


def test_leave_one_out_hides_the_edge_and_compares_with_baselines(data):
    popularity = {"alerts": {"T1": 19, "T2": 11, "T9": 0}}
    loo = graph_ml.leave_one_out(
        data, "Technique", list(graph_ml.SCORERS), baselines=popularity
    )
    fim, ssh = loo["rows"]
    # T1 shares rules 1 and 2 with ssh, T2 rules 2 and 3: a tie for common neighbours,
    # and Adamic-Adar prefers T1, whose rule 1 detects nothing else
    assert ssh["ranks"]["cn"] == 1.5 and ssh["ranks"]["aa"] == 1
    assert ssh["top"]["aa"] == ["T1", "T2", "T3"]
    assert fim["ranks"]["aa"] == 5.5  # nothing to go on: all 10 candidates tie
    assert loo["n"] == 2 and loo["metrics"]["aa"]["hits1"] == 1
    assert loo["metrics"]["aa"]["mrr"] == pytest.approx((1 + 1 / 5.5) / 2, abs=1e-4)
    assert fim["ranks"]["alerts"] == 6.5 and ssh["ranks"]["alerts"] == 1
    assert loo["metrics"]["random"]["hits1"] == 0.2  # 2 edges x 1/10
    # the declared edges are back afterwards
    assert graph_ml.coverage_graph(data).has_edge(
        ("Runbook", "runbooks/ssh"), ("Technique", "T1")
    )


def test_candidates_gap_and_direct_findings(data):
    res = graph_ml.compute(data)
    # T1.1 inherits the coverage of T1, so it is neither a candidate nor a gap
    assert [(e["technique"], e["rules"]) for e in res["predicted"]] == [
        ("T2", [2, 3]),
        ("T3", [3]),
    ]
    assert {e["verdict"] for e in res["predicted"]} == {"not reviewed"}
    assert (res["predicted"][1]["alerts"], res["predicted"][1]["technique_alerts"]) == (
        1,
        3,
    )
    assert {g["technique"]: g["status"] for g in res["gap"]} == {
        "T2": "metadata",
        "T3": "partly",
        "T4": "uncovered",
        "T5": "uncovered",
    }
    [only] = res["rules_only_via_technique"]
    assert (only["rule"], only["via"]) == (8, {"T1": ["runbooks/ssh"]})
    assert only["only_rule_at_top_level"] and only["hosts"] == ["db"]
    [orphan] = res["techniques_without_rule"]
    assert (orphan["runbook"], orphan["technique"]) == ("runbooks/fim", "T9")


def test_uncovered_techniques_group_by_a_shared_rule_ancestor(data):
    [group] = graph_ml.compute(data)["new_runbooks"]
    assert (group["techniques"], group["rules"]) == (["T4", "T5"], [6, 7])
    assert (group["alerts"], group["shared_parent"], group["teams"]) == (5, 60, ["Web"])
    assert (group["related_rules"], group["related_alerts"]) == ([9], 6)


def test_gap_must_equal_the_cypher_finding(data):
    data["finding"][0]["alerts"] = 12
    with pytest.raises(LoadError, match="differs from the finding"):
        graph_ml.compute(data)


def test_spearman():
    assert graph_ml.spearman([1, 2, 3], [10, 20, 30]) == 1
    assert graph_ml.spearman([1, 2, 3], [3, 2, 1]) == -1
    assert graph_ml.spearman([1, 1, 2], [1, 2, 3]) == pytest.approx(0.866, abs=1e-3)
    assert graph_ml.spearman([1, 1], [1, 2]) == 0


class FakeGraph:
    """Answers the module's queries from the fixture; records what was asked."""

    def __init__(self, data: dict) -> None:
        self.answers = {
            graph_ml.QUERIES[name]: [{"a": a, "b": b} for a, b in data[name]]
            if name in ("covers_rule", "covers_technique", "child_of")
            else [data["counts"]]
            if name == "counts"
            else data[name]
            for name in graph_ml.QUERIES
        }
        self.data, self.asked = data, []

    def query(self, cypher: str, params: dict | None = None) -> list[dict]:
        self.asked.append(cypher)
        if cypher == graph_ml.RULES_QUERY:
            return [r for r in self.data["rules"] if r["id"] in params["ids"]]
        return copy.deepcopy(self.answers.get(cypher, self.data["finding"]))


def test_offline_rebuild_gives_the_same_bytes(data, tmp_path):
    from PIL import Image

    paths = [tmp_path / name for name in ("g.json", "g.md", "g.png")]
    graph = FakeGraph(data)
    doc, written = graph_ml.run(graph, *paths)
    assert written == paths
    online = [p.read_bytes() for p in paths]
    again, _ = graph_ml.run(None, *paths)
    assert [p.read_bytes() for p in paths] == online
    assert again == doc == json.loads(paths[0].read_text())
    with Image.open(paths[2]) as image:
        assert image.size == (WIDTH, HEIGHT)
    assert len(graph.asked) == len(graph_ml.QUERIES) + 2
    written_clauses = ("CREATE", "MERGE", "SET ", "DELETE", "REMOVE")
    assert not [q for q in graph.asked if any(c in q for c in written_clauses)]


def test_page_says_what_the_evaluation_is_worth(data):
    page = graph_ml.render({"graph": data, "results": graph_ml.compute(data)})
    assert "**n = 2.** One edge moves Hits@1 by 50 points" in page
    assert "candidates for a person to confirm" in page
    assert "fim COVERS T9: no rule detects that technique" in page
    assert "| baseline: random order | 0.20/2 |" in page


def test_cli_offline_without_the_json_file(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(
        graph_ml.run, "__defaults__", (None, *[tmp_path / n for n in "abc"])
    )
    assert cli.main(["analysis", "graph-ml", "--offline"]) == 1
    assert "run `uv run kg analysis graph-ml` first" in capsys.readouterr().err
