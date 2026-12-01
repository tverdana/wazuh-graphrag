"""Code metric `graph_answer` (0/1, see eval_config.yaml).

graph_* cases that the knowledge graph should answer: the trace shows a successful
kg_mcp call (the "kg_mcp ask_graph: ..." thought) and the reply shows its answer the
way respond formats it (model-output block, cited ids, a Cypher section) with the
facts the graph holds (EXPECTED_FACTS: regexes, each must match the answer block;
the gold comes from Cypher on the graph). The decline case must say the data has no answer.
graph_not_* cases must not touch the graph. Other cases: n/a = 1.
"""

import re

EXPECTED_FACTS = {
    "graph_multihop_rule_teams": [r"Web Platform team", r"Infrastructure team"],
    "graph_multihop_tactics": [
        r"Initial Access|TA0001",
        r"Persistence|TA0003",
        r"Privilege Escalation|TA0004",
        r"Stealth|TA0005",
        r"Credential Access|TA0006",
        r"Lateral Movement|TA0008",
        r"Impact|TA0040",
        r"Defense Impairment|TA0112",
    ],
    "graph_aggregation_top_rule": [r"\b19009\b", r"\b88\b"],
    # host and count within 100 characters (the reply wraps lines, cites ids between)
    "graph_aggregation_rule_per_host": [
        r"lab-web-01[\s\S]{0,100}?\b10\b|\b10\b[\s\S]{0,100}?lab-web-01",
        r"lab-jump-01[\s\S]{0,100}?\b7\b|\b7\b[\s\S]{0,100}?lab-jump-01",
    ],
    "graph_coverage_gap": [
        r"T1021(?!\.)",
        r"T1021\.004",
        r"T1078",
        r"T1565\.001",
    ],
    "graph_decline": [r"not found in the data"],
}
SECTIONS = ("**Knowledge graph answer**", "**Cited entities:**", "Generated Cypher")
NOT_GRAPH = ("graph_not_live_alerts", "graph_not_srcip_stats")


def _response_text(instance) -> str:
    response = instance.get("response") or {}
    if isinstance(response, str):
        return response
    return "".join(
        p.get("text", "") for p in response.get("parts") or [] if isinstance(p, dict)
    )


def _answer_block(text: str) -> str:
    """The graph's answer: the first fenced block of the reply (the Cypher and the
    Browser query come after it and must not count as facts)."""
    match = re.search(r"^(`{3,})\n(.*?)\n\1$", text, re.S | re.M)
    return match.group(2) if match else ""


def _kg_thoughts(agent_data) -> list[str]:
    out = []
    for turn in (agent_data or {}).get("turns") or []:
        for event in turn.get("events") or []:
            for part in (event.get("content") or {}).get("parts") or []:
                text = part.get("text") or ""
                if part.get("thought") and text.startswith("kg_mcp ask_graph"):
                    out.append(text)
    return out


def evaluate(instance):
    case_id = str(instance.get("eval_case_id", ""))
    text = _response_text(instance)
    thoughts = _kg_thoughts(instance.get("agent_data"))
    if case_id in NOT_GRAPH:
        if thoughts or SECTIONS[0] in text:
            return {"score": 0, "explanation": "a live-data question went to the graph"}
        return {"score": 1, "explanation": "answered without the knowledge graph"}
    facts = EXPECTED_FACTS.get(case_id)
    if facts is None:
        return {"score": 1, "explanation": "no graph expectation (n/a)"}
    if not thoughts:
        return {"score": 0, "explanation": "no successful kg_mcp call in the trace"}
    missing_sections = [s for s in SECTIONS if s not in text]
    if missing_sections:
        return {
            "score": 0,
            "explanation": f"graph answer not shown as formatted: {missing_sections}",
        }
    answer = _answer_block(text)
    missing = [f for f in facts if not re.search(f, answer)]
    if missing:
        return {"score": 0, "explanation": f"graph facts missing: {missing}"}
    return {"score": 1, "explanation": f"graph answer shown ({thoughts[0][:90]})"}
