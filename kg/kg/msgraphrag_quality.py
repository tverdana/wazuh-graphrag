"""Extraction quality of the GraphRAG index against the ontology (no LLM).

graphrag extracts entities with a title, a type and a description, and untyped
relationships with a description, from each text unit (= card, D24). This module
aligns them with the graph's nodes and measures:

- entity recall per card: the share of the card's `entity_ids` that some entity
  extracted from that card aligns with;
- extracted entities that align with no node of the graph (IPs, user names, tools,
  generic concepts), and titles not grounded in the text: a word of the title in none
  of the cards it was extracted from (a name the model supplied);
- splits: ontology entities that several graphrag entities align with (graphrag merges
  entities by exact title only, so "T1110.001" and "T1110.001 PASSWORD GUESSING" stay
  two entities);
- relationships: both ends aligned -> the graph's direct relationship types between
  the two nodes, alerts linking them (a host and a rule that fired on it, or a
  technique such a rule detects), a 2-hop path, or no path (a relation the graph does
  not have: stated only in a card's prose, wrong, or invented; all of them kept).

Alignment is lexical and exact: an id in the title (T1110, T1110.001, TA0006, M1036,
"RULE 5712", "AGENT 002", a host name; a bare number typed RULE or AGENT), or the title
equal to a node's name (technique, tactic and mitigation names, team names, runbook
ids and titles), case-insensitive; a name
shared by nodes of several labels ("Vulnerability Scanning" is T1595.002 and M1016)
keeps the label of graphrag's entity type when one fits. Names are read from the graph
through ReadOnlyGraph (`kg graphrag quality`).
"""

import re
from collections import Counter, defaultdict
from pathlib import Path

from kg.client import ReadOnlyGraph
from kg.msgraphrag import OUTPUT_DIR, read_table
from kg.ontology import entity_id, parse_entity_id

ATTACK_ID = re.compile(r"\b(TA\d{4}|T\d{4}(?:\.\d{3})?|M\d{4})\b")
RULE_ID = re.compile(r"\b(?:RULE|SID)\s*(?:ID\s*)?#?\s*(\d{1,6})\b")
AGENT_ID = re.compile(r"\bAGENT\s*(?:ID\s*)?#?\s*(\d{3})\b")
NAMED_LABELS = {  # label -> property holding its name
    "Technique": "name",
    "Tactic": "name",
    "Mitigation": "name",
    "Team": "id",
    "Runbook": "title",
}
EXAMPLES = 8


def norm(text: str) -> str:
    return re.sub(r"\s+", " ", str(text).upper().strip().strip("\"'"))


class Aligner:
    """graphrag entity title -> ontology entity ids (typed, `Label:id`)."""

    def __init__(self, graph: ReadOnlyGraph) -> None:
        self.ids: dict[str, str] = {}  # TECHNIQUE/TACTIC/MITIGATION id -> entity id
        for label in ("Technique", "Tactic", "Mitigation"):
            for row in graph.query(f"MATCH (n:{label}) RETURN n.id AS id"):
                self.ids[row["id"].upper()] = entity_id(label, row["id"])
        self.rules = {
            row["id"] for row in graph.query("MATCH (n:Rule) RETURN n.id AS id")
        }
        self.agents = {
            row["id"] for row in graph.query("MATCH (n:Agent) RETURN n.id AS id")
        }
        self.hosts = {
            norm(row["id"]): entity_id("Host", row["id"])
            for row in graph.query("MATCH (n:Host) RETURN n.id AS id")
        }
        self.names: dict[str, set[str]] = defaultdict(set)
        for label, prop in NAMED_LABELS.items():
            for row in graph.query(
                f"MATCH (n:{label}) RETURN n.id AS id, n.{prop} AS name"
            ):
                if row["name"]:
                    self.names[norm(row["name"])].add(entity_id(label, row["id"]))
        for row in graph.query("MATCH (n:Runbook) RETURN n.id AS id"):
            self.names[norm(row["id"])].add(entity_id("Runbook", row["id"]))

    def align(self, title: str, gtype: str = "") -> set[str]:
        t = norm(title)
        named = self.names.get(t, set())
        typed = {e for e in named if e.split(":")[0].upper() == norm(gtype)}
        named = typed or named
        found = {self.ids[m] for m in ATTACK_ID.findall(t) if m in self.ids}
        found |= {
            entity_id("Rule", int(m))
            for m in RULE_ID.findall(t)
            if int(m) in self.rules
        }
        found |= {
            entity_id("Agent", m) for m in AGENT_ID.findall(t) if m in self.agents
        }
        if t.isdigit():  # "503" typed RULE, "002" typed AGENT
            if norm(gtype) == "RULE" and int(t) in self.rules:
                found.add(entity_id("Rule", int(t)))
            if norm(gtype) == "AGENT" and t in self.agents:
                found.add(entity_id("Agent", t))
        found |= {
            eid
            for host, eid in self.hosts.items()
            if re.search(rf"(?<![\w-]){re.escape(host)}(?![\w-])", t)
        }
        return found | named


def analyse(graph: ReadOnlyGraph, output_dir: Path = OUTPUT_DIR) -> dict:
    documents = read_table("documents", output_dir)
    units = read_table("text_units", output_dir)
    entities = read_table("entities", output_dir)
    relationships = read_table("relationships", output_dir)
    unit_card = dict(zip(units["id"], units["document_id"], strict=True))
    card_ids = {r.id: list(r.raw_data["entity_ids"]) for r in documents.itertuples()}
    card_type = {r.id: r.raw_data["type"] for r in documents.itertuples()}
    aligner = Aligner(graph)

    aligned = {r.title: aligner.align(r.title, r.type) for r in entities.itertuples()}
    etype = dict(zip(entities["title"], entities["type"], strict=True))
    # per card: ontology ids of the entities extracted from it
    from_card: dict[str, set[str]] = defaultdict(set)
    for r in entities.itertuples():
        for unit in r.text_unit_ids:
            from_card[unit_card[unit]] |= aligned[r.title]
    per_card = []
    for card, ids in card_ids.items():
        hit = [e for e in ids if e in from_card[card]]
        per_card.append(
            {
                "card": card,
                "type": card_type[card],
                "entity_ids": len(ids),
                "found": len(hit),
                "missed": [e for e in ids if e not in from_card[card]],
            }
        )
    by_type: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0])
    by_label: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for row in per_card:
        t = by_type[row["type"]]
        t[0] += 1
        t[1] += row["found"]
        t[2] += row["entity_ids"]
    for card, ids in card_ids.items():
        for e in ids:
            label = e.split(":")[0]
            by_label[label][0] += e in from_card[card]
            by_label[label][1] += 1

    unmatched = [r for r in entities.itertuples() if not aligned[r.title]]
    card_text = {r.id: r.text.upper() for r in documents.itertuples()}
    ungrounded = [
        {
            "title": r.title,
            "type": r.type,
            "missing": missing,
            "cards": sorted({unit_card[u] for u in r.text_unit_ids}),
        }
        for r in entities.itertuples()
        if (
            missing := _missing_words(
                r.title, [card_text[unit_card[u]] for u in r.text_unit_ids]
            )
        )
    ]
    # splits: ontology id -> graphrag titles aligned with it
    titles_of: dict[str, set[str]] = defaultdict(set)
    for title, ids in aligned.items():
        for e in ids:
            titles_of[e].add(title)
    in_cards = {e for ids in card_ids.values() for e in ids}
    splits = {e: sorted(t) for e, t in titles_of.items() if len(t) > 1}

    rels = _relationships(graph, relationships, aligned, etype, unit_card)
    return {
        "cards": len(card_ids),
        "entities": len(entities),
        "relationships": len(relationships),
        "recall_micro": _ratio(
            sum(r["found"] for r in per_card), sum(r["entity_ids"] for r in per_card)
        ),
        "recall_macro": _ratio(
            sum(r["found"] / r["entity_ids"] for r in per_card if r["entity_ids"]),
            sum(1 for r in per_card if r["entity_ids"]),
        ),
        "recall_by_card_type": {
            t: {"cards": n, "found": f, "entity_ids": total, "recall": _ratio(f, total)}
            for t, (n, f, total) in sorted(by_type.items())
        },
        "recall_by_label": {
            label: {"found": f, "mentions": n, "recall": _ratio(f, n)}
            for label, (f, n) in sorted(by_label.items())
        },
        "cards_full_recall": sum(r["found"] == r["entity_ids"] for r in per_card),
        "per_card": per_card,
        "aligned_entities": len(entities) - len(unmatched),
        "unmatched_entities": len(unmatched),
        "unmatched_by_type": dict(Counter(r.type for r in unmatched).most_common()),
        "unmatched_examples": {
            t: [r.title for r in unmatched if r.type == t][:EXAMPLES]
            for t, _ in Counter(r.type for r in unmatched).most_common()
        },
        "ungrounded_titles": len(ungrounded),
        "ungrounded_examples": ungrounded[: 4 * EXAMPLES],
        "ontology_ids_in_cards": len(in_cards),
        "ontology_ids_aligned": len(in_cards & set(titles_of)),
        "split_ids": len(splits),
        "split_ids_in_cards": len(set(splits) & in_cards),
        "split_sizes": dict(sorted(Counter(len(t) for t in splits.values()).items())),
        "split_examples": dict(
            sorted(splits.items(), key=lambda kv: (-len(kv[1]), kv[0]))[:EXAMPLES]
        ),
        **rels,
    }


def _relationships(graph, relationships, aligned, etype, unit_card) -> dict:
    pairs, outside = [], Counter()
    type_pairs = Counter()
    for r in relationships.itertuples():
        type_pairs[f"{etype.get(r.source, '?')} -> {etype.get(r.target, '?')}"] += 1
        a, b = aligned.get(r.source, set()), aligned.get(r.target, set())
        if not a or not b:
            outside["one end" if (a or b) else "no end"] += 1
            continue
        for ea in sorted(a):
            for eb in sorted(b):
                if ea != eb:
                    pairs.append((r, ea, eb))
    found = _check_pairs(graph, [(ea, eb) for _, ea, eb in pairs])
    kinds: Counter = Counter()
    rel_types: Counter = Counter()
    order = ("direct", "alerts", "2 hops", "no path")
    best: dict[str, str] = {}  # relationship id -> best kind over its aligned pairs
    by_id = {}
    for r, ea, eb in pairs:
        direct, alerts, two = found[(ea, eb)]
        kind = (
            "direct"
            if direct
            else "alerts"
            if alerts
            else "2 hops"
            if two
            else "no path"
        )
        rel_types.update(direct)
        by_id[r.id] = r
        if r.id not in best or order.index(kind) < order.index(best[r.id]):
            best[r.id] = kind
    examples = [
        {
            "source": r.source,
            "target": r.target,
            "aligned": sorted(aligned[r.source] | aligned[r.target]),
            "description": r.description,
            "cards": sorted({unit_card[u] for u in r.text_unit_ids}),
        }
        for rid, kind in best.items()
        if kind == "no path"
        for r in [by_id[rid]]
    ]
    kinds.update(best.values())
    return {
        "relationship_type_pairs": dict(type_pairs.most_common(15)),
        "relationships_outside_ontology": dict(outside),
        "relationships_aligned": len(best),
        "relationships_by_graph_support": {k: kinds.get(k, 0) for k in order},
        "graph_relationship_types": dict(rel_types.most_common()),
        "no_path_examples": examples,  # every relationship without a path
    }


def _check_pairs(graph, pairs) -> dict:
    """(a, b) -> (direct relationship types, linked by an alert, 2-hop path)."""
    rows = [
        {"i": i, "al": la, "aid": ia, "bl": lb, "bid": ib}
        for i, (a, b) in enumerate(pairs)
        for (la, ia), (lb, ib) in [(parse_entity_id(a), parse_entity_id(b))]
    ]
    out = {}
    for label_a in {r["al"] for r in rows}:
        for label_b in {r["bl"] for r in rows if r["al"] == label_a}:
            batch = [r for r in rows if r["al"] == label_a and r["bl"] == label_b]
            result = graph.query(
                f"UNWIND $rows AS p MATCH (a:{label_a} {{id: p.aid}}), "
                f"(b:{label_b} {{id: p.bid}}) "
                "RETURN p.i AS i, "
                "COLLECT { MATCH (a)-[r]-(b) RETURN DISTINCT type(r) } AS direct, "
                "(EXISTS { (a)-[:RAISED_ON|TRIGGERED_BY]-(:Alert)"
                "-[:RAISED_ON|TRIGGERED_BY]-(b) } "
                "OR EXISTS { (a)-[:RAISED_ON]-(:Alert)-[:TRIGGERED_BY]->(:Rule)"
                "-[:DETECTS]->(b) } "
                "OR EXISTS { (a)<-[:DETECTS]-(:Rule)<-[:TRIGGERED_BY]-(:Alert)"
                "-[:RAISED_ON]-(b) }) AS alerts, "
                "EXISTS { (a)--(m)--(b) WHERE NOT m:Card AND NOT m:Alert } AS two",
                {"rows": batch},
            )
            for row in result:
                out[pairs[row["i"]]] = (row["direct"], row["alerts"], row["two"])
    for pair in pairs:
        out.setdefault(pair, ([], False, False))
    return out


def _missing_words(title: str, texts: list[str]) -> list[str]:
    """Words of the title (letters/digits, 2+ characters) that no text contains."""
    words = re.findall(r"[A-Z0-9][A-Z0-9.@_/-]*[A-Z0-9]", norm(title))
    return [
        w
        for w in words
        if not any(
            re.search(rf"(?<![A-Z0-9]){re.escape(w)}(?![A-Z0-9])", t) for t in texts
        )
    ]


def _ratio(a, b):
    return round(a / b, 3) if b else None
