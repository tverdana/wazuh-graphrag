"""Schema-aware expansion and the hybrid strategy (fake graph, fake Text2Cypher)."""

from kg import retrieval
from kg.retrieval import expansion, hybrid, llm
from kg.retrieval.linking import Link
from kg.retrieval.text2cypher import CypherResult

# (start, type, end, properties) - a small slice of the lab graph
GROUPS = [f"G{i:04}" for i in range(12)]
EDGES = [
    ("Rule:5712", "CHILD_OF", "Rule:5710", {"via": ["if_matched_sid"]}),
    ("Rule:5712", "DETECTS", "Technique:T1110", {}),
    ("Rule:5710", "DETECTS", "Technique:T1110.001", {}),
    ("Technique:T1110.001", "SUBTECHNIQUE_OF", "Technique:T1110", {}),
    ("Technique:T1110", "IN_TACTIC", "Tactic:TA0006", {}),
    ("Runbook:runbooks/ssh-bruteforce", "COVERS", "Rule:5712", {}),
    ("Host:lab-web-01", "OWNED_BY", "Team:Web Platform team", {}),
    ("Host:lab-web-01", "RUNS_AGENT", "Agent:001", {}),
    *((f"ThreatGroup:{g}", "USES", "Technique:T1110", {}) for g in GROUPS),
]
ALERT_ROWS = [  # (host, rule, alerts)
    ("lab-web-01", 5712, 12),
    ("lab-web-01", 5710, 123),
]
EVIDENCE = {
    "Rule:5712": 12,
    "Rule:5710": 123,
    "Technique:T1110": 12,
    "Technique:T1110.001": 123,
    "Tactic:TA0006": 135,
    "Host:lab-web-01": 135,
    "Team:Web Platform team": 135,
    "Agent:001": 135,
    "Runbook:runbooks/ssh-bruteforce": 12,
}
PROPS = {
    "Rule:5712": {"level": 10, "description": "sshd: brute force.", "groups": ["sshd"],
                  "frequency": 8, "timeframe": 120, "status": "enabled",
                  "first": "2026-10-25T04:18:00.000Z", "last": "2026-11-18T05:23:00.000Z"},
    "Host:lab-web-01": {"role": "nginx web front-end", "criticality": "high",
                        "should_be_monitored": True, "team": "Web Platform team",
                        "agent": "001", "agent_status": "active"},
    "Technique:T1110": {"name": "Brute Force", "description": "Adversaries may brute force. More.(Citation: X)"},
    "Technique:T1110.001": {"name": "Password Guessing", "parent": "T1110", "parent_name": "Brute Force"},
}  # fmt: skip


def label_id(eid: str):
    label, node_id = eid.split(":", 1)
    return label, int(node_id) if label == "Rule" else node_id


class FakeGraph:
    def __init__(self) -> None:
        self.queries: list[str] = []

    def query(self, cypher: str, params=None) -> list[dict]:
        self.queries.append(cypher)
        if cypher.startswith("MATCH (h:Host)<-[:RAISED_ON]-(a:Alert)"):
            return [
                {"host": h, "rule": r, "alerts": n, "first": "2026-10-25T04:18:00.000Z",
                 "last": "2026-11-18T05:23:00.000Z", "srcips": ["203.0.113.45"] * n,
                 "srcusers": ["guest"], "dstusers": []}
                for h, r, n in ALERT_ROWS
                if h in params["hosts"] or r in params["rules"]
            ]  # fmt: skip
        label = cypher.split("MATCH (")[1].split(":")[1].split(" ")[0]
        if "WITH m," in cypher:  # header
            return [
                {"id": i, "p": PROPS.get(f"{label}:{i}", {"name": f"name of {i}"}),
                 "alerts": EVIDENCE.get(f"{label}:{i}", 0)}
                for i in params["ids"]
            ]  # fmt: skip
        rows = []
        for node_id in params["ids"]:
            eid = f"{label}:{node_id}"
            for start, rtype, end, props in EDGES:
                if eid not in (start, end):
                    continue
                other = end if start == eid else start
                olabel, oid = label_id(other)
                rows.append(
                    {"src": node_id, "type": rtype, "out": start == eid, "label": olabel,
                     "id": oid, "props": props, "alerts": EVIDENCE.get(other, 0)}
                )  # fmt: skip
        return rows


def seed(eid: str, score: float = 1.0, how: str = "id") -> Link:
    label, node_id = label_id(eid)
    return Link(eid, label, node_id, str(node_id), how, score, str(node_id))


def blocks(max_hops=2, seeds=("Rule:5712",)):
    expander = expansion.Expander(FakeGraph(), max_hops)
    items = expander.items([seed(s) for s in seeds])
    return {item.id.removeprefix("facts/"): item for item in items}, items, expander


def test_zero_hops_gives_the_seeds_own_facts() -> None:
    by_id, items, _ = blocks(max_hops=0)
    assert list(by_id) == ["Rule:5712"]
    text = items[0].text
    assert text == (
        "Rule:5712: Wazuh rule, level 10: sshd: brute force; groups sshd; correlation: "
        "fires after 8 matches within 120 s; alerts in the lab: 12 "
        "(2026-10-25 04:18 to 2026-11-18 05:23 UTC)."
    )


def test_two_hops_over_ontology_types_with_aggregated_alerts() -> None:
    by_id, items, expander = blocks()
    hops = {eid: node.hop for eid, node in expander.last_nodes.items()}
    assert hops["Rule:5712"] == 0
    assert hops["Rule:5710"] == hops["Technique:T1110"] == hops["Host:lab-web-01"] == 1
    assert hops["Tactic:TA0006"] == hops["Team:Web Platform team"] == 2
    assert max(hops.values()) == 2
    assert "Agent:001" in hops  # 2 hops: Rule -ALERTS- Host -RUNS_AGENT- Agent
    rule = by_id["Rule:5712"].text
    assert (
        "- detects techniques (DETECTS, 1): Technique:T1110 (Brute Force), 12 alerts"
        in rule
    )
    assert (
        "- parent rules (CHILD_OF, 1): Rule:5710" in rule
        and "via if_matched_sid" in rule
    )
    assert (
        "- covered by runbooks (COVERS ←, 1): Runbook:runbooks/ssh-bruteforce" in rule
    )
    assert (
        "- alerts per host (ALERTS, 1): Host:lab-web-01: 12 alerts, 2026-10-25 04:18 to "
        "2026-11-18 05:23, source IPs 203.0.113.45 (12), users guest (1)"
    ) in rule
    assert not any("Alert:" in e for item in items for e in item.entity_ids)
    assert "Host:lab-web-01" in by_id["Rule:5712"].entity_ids


def test_fan_out_is_capped_and_the_total_reported() -> None:
    by_id, _, expander = blocks(seeds=("Technique:T1110",))
    line = next(x for x in by_id["Technique:T1110"].text.splitlines() if "USES" in x)
    assert line.startswith(
        f"- used by threat groups (USES ←, 12, top {expansion.CAPS[0]} by alerts): "
    )
    assert line.count("ThreatGroup:") == expansion.CAPS[0]
    reached = [e for e in expander.last_nodes if e.startswith("ThreatGroup:")]
    assert len(reached) == expansion.CAPS[0]


def test_ranking_seed_first_then_evidence_then_hop() -> None:
    _, items, expander = blocks()
    assert items[0].id == "facts/Rule:5712"
    scores = [item.score for item in items]
    assert scores == sorted(scores, reverse=True)
    nodes = expander.last_nodes
    assert nodes["Rule:5710"].score == 0.5 * expansion.EVIDENCE_BOOST  # hop 1, alerts
    assert nodes["Tactic:TA0006"].score == 0.25 * expansion.EVIDENCE_BOOST
    assert nodes["ThreatGroup:G0000"].score == 0.25  # hop 2, no alerts


def test_to_one_relationships_are_properties() -> None:
    by_id, _, _ = blocks()
    host = by_id["Host:lab-web-01"].text
    assert host.startswith(
        "Host:lab-web-01: host, nginx web front-end, criticality high; should be "
        "monitored by Wazuh; owner Team:Web Platform team; Wazuh agent Agent:001 (active)"
    )
    assert "(OWNED_BY" not in host and "(RUNS_AGENT" not in host
    assert {"Team:Web Platform team", "Agent:001"} <= set(
        by_id["Host:lab-web-01"].entity_ids
    )
    sub = by_id["Technique:T1110.001"].text
    assert "sub-technique of Technique:T1110 (Brute Force)" in sub
    brute = by_id["Technique:T1110"].text
    assert "Adversaries may brute force." in brute and "Citation" not in brute


class FakeText2Cypher:
    def __init__(self, result: CypherResult) -> None:
        self.result = result

    def run(self, question, links, dry_run=False):
        return self.result


def strategy(result: CypherResult | None) -> hybrid.HybridStrategy:
    strat = hybrid.HybridStrategy.__new__(hybrid.HybridStrategy)
    graph = FakeGraph()
    strat.linker = type("L", (), {"link": lambda self, q: [seed("Rule:5712")]})()
    strat.expander = expansion.Expander(graph)
    strat.text2cypher = FakeText2Cypher(result) if result else None
    strat.dry_run, strat.variant = False, "hybrid"
    strat.trace, strat.usage = {}, llm.Usage()
    strat.count_tokens = lambda text: len(text.split())  # a fake tokenizer
    return strat


def test_hybrid_puts_valid_rows_first_and_falls_back_otherwise() -> None:
    rows = retrieval.Item(
        "cypher/result", "query result", ["Technique:T1110"], 1.0, "rows"
    )
    ok = CypherResult("rows", "MATCH ...", "MATCH ...\nLIMIT 50", rows=1, item=rows,
                      usage=llm.Usage(2000, 30, 50))  # fmt: skip
    strat = strategy(ok)
    run = retrieval.retrieve("What does rule 5712 detect?", strat)
    assert run.items[0].id == "cypher/result" and run.items[1].id == "facts/Rule:5712"
    assert run.usage.total_tokens == 2080
    assert run.trace["text2cypher"]["status"] == "rows"
    assert run.trace["links"][0]["entity_id"] == "Rule:5712"
    for status in ("rejected", "error", "empty"):
        run = retrieval.retrieve("q", strategy(CypherResult(status, "CREATE (n)")))
        assert run.items[0].id == "facts/Rule:5712"
        assert all(i.type == "facts" for i in run.items)
        assert run.trace["text2cypher"]["cypher"] == "CREATE (n)"
    run = retrieval.retrieve("q", strategy(None))  # --no-text2cypher
    assert run.trace["text2cypher"] is None and run.usage.total_tokens == 0


def test_hybrid_context_fills_the_same_budget() -> None:
    run = retrieval.retrieve("q", strategy(None), budget=600)
    assert run.context_tokens <= 600 and run.dropped
    # every item carries a measured count, like Card.tokens
    assert all(i.tokens == len(i.text.split()) for i in run.items + run.dropped)
    assert all(retrieval.block(d)[1] > 600 - run.context_tokens for d in run.dropped)
