"""Entity linking without an LLM: which graph entities a question names.

1. Exact ids: ATT&CK technique (T1110, T1110.001), tactic (TA0006) and mitigation
   (M1036) ids; Wazuh rule ids after "rule(s)" or "sid" ("rule 5712", "rules 5710
   and 5712"); agent ids after "agent" ("agent 002").
2. Exact names, as a whole phrase of the question (case and punctuation ignored):
   host and team names and runbook titles and ids (few, read once); technique, tactic
   and mitigation names through the full-text index `entity_names` (Cypher SEARCH
   clause; the index proposes, the phrase test decides). An ATT&CK name inside a
   longer matched ATT&CK name is dropped ("Execution" inside "User Execution").
3. Fallback, only when 1-2 find nothing: the top FALLBACK_CARDS cards by vector
   similarity, then (:Card)-[:DESCRIBES]->(entity) in the same READ query.

Every link is a node of the graph. Scores: 1.0 for an exact id, 0.9 for an exact
name, the card's similarity for the card's subject and half of it for the other
entities the card describes.
"""

import re
from dataclasses import dataclass

import neo4j
from neo4j_graphrag.retrievers import VectorCypherRetriever
from neo4j_graphrag.types import RetrieverResultItem

from kg.client import ReadOnlyGraph
from kg.embeddings import QueryEmbedder
from kg.ontology import entity_id

FULLTEXT_INDEX = "entity_names"
FULLTEXT_LIMIT = 100
FALLBACK_CARDS = 3
FALLBACK_SEEDS = 6
ID_SCORE, NAME_SCORE = 1.0, 0.9
ATTACK_LABELS = ("Technique", "Tactic", "Mitigation")

TECHNIQUE_ID = re.compile(r"\b(T\d{4}(?:\.\d{3})?)\b", re.I)
TACTIC_ID = re.compile(r"\b(TA\d{4})\b", re.I)
MITIGATION_ID = re.compile(r"\b(M\d{4})\b", re.I)
RULE_IDS = re.compile(
    r"\b(?:rules?|sid)\s*(?:id\s*)?#?\s*(\d{1,6}(?:\s*(?:,|/|&|and|or)\s*\d{1,6})*)\b",
    re.I,
)
AGENT_ID = re.compile(r"\bagent\s+(?:id\s+)?(\d{3,8})\b", re.I)
WORD = re.compile(r"[a-z0-9]+")
STOPWORDS = frozenset(
    "a an and are as at be by did do does for from has have how in is it its many "
    "much of on or the their them these this those to was were what when where which "
    "who whose why with".split()
)


@dataclass(frozen=True)
class Link:
    entity_id: str  # Label:id
    label: str
    id: object  # int for rules
    name: str  # display name (technique name, host id, ...)
    how: str  # "id", "name" or "vector"
    score: float
    mention: str  # the words of the question, or the card it came from


def normalize(text: str) -> str:
    """Lower-case words separated by single spaces, padded: ` lab db 01 `."""
    return " " + " ".join(WORD.findall(text.lower())) + " "


def phrase_span(name: str, question: str) -> tuple[int, int] | None:
    """Where `name` occurs as a whole phrase in the normalized question."""
    needle = normalize(name)
    if needle.strip() == "":
        return None
    at = normalize(question).find(needle)
    return None if at < 0 else (at, at + len(needle))


class Linker:
    def __init__(
        self,
        graph: ReadOnlyGraph,
        embedder: QueryEmbedder | None = None,
        fallback: bool = True,
    ) -> None:
        self.graph = graph
        self._embedder = embedder
        self._fallback = fallback
        self._retriever: VectorCypherRetriever | None = None
        # the small runtime sets, read once: (label, id, names to match)
        self._named = [
            (r["label"], r["id"], r["names"])
            for r in graph.query(
                "MATCH (h:Host) RETURN 'Host' AS label, h.id AS id, [h.id] AS names "
                "UNION ALL MATCH (t:Team) RETURN 'Team' AS label, t.id AS id, "
                "[t.id] AS names "
                "UNION ALL MATCH (b:Runbook) RETURN 'Runbook' AS label, b.id AS id, "
                "[b.id, b.title, replace(split(b.id, '/')[-1], '-', ' ')] AS names"
            )
        ]

    def link(self, question: str) -> list[Link]:
        links = self.by_id(question) + self.by_name(question)
        if not links and self._fallback:
            links = self.by_vector(question)
        best: dict[str, Link] = {}
        for link in links:
            if link.entity_id not in best or link.score > best[link.entity_id].score:
                best[link.entity_id] = link
        return sorted(best.values(), key=lambda lk: (-lk.score, lk.entity_id))

    # 1. exact ids ------------------------------------------------------------------

    def by_id(self, question: str) -> list[Link]:
        wanted: dict[str, list] = {
            "Technique": [m.upper() for m in TECHNIQUE_ID.findall(question)],
            "Tactic": [m.upper() for m in TACTIC_ID.findall(question)],
            "Mitigation": [m.upper() for m in MITIGATION_ID.findall(question)],
            "Rule": [
                int(n)
                for group in RULE_IDS.findall(question)
                for n in re.findall(r"\d+", group)
            ],
            "Agent": AGENT_ID.findall(question),
        }
        links = []
        for label, ids in wanted.items():
            if not ids:
                continue
            name = "description" if label == "Rule" else "name"
            rows = self.graph.query(
                f"MATCH (n:{label}) WHERE n.id IN $ids RETURN n.id AS id, n.{name} AS name",
                {"ids": list(dict.fromkeys(ids))},
            )
            for r in rows:
                name = r["name"] or str(r["id"])
                links.append(
                    Link(
                        entity_id(label, r["id"]),
                        label,
                        r["id"],
                        name,
                        "id",
                        ID_SCORE,
                        str(r["id"]),
                    )
                )
        return links

    # 2. exact names ----------------------------------------------------------------

    def by_name(self, question: str) -> list[Link]:
        found: list[tuple[tuple[int, int], Link]] = []
        for label, node_id, names in self._named:
            for name in names:
                if span := phrase_span(name, question):
                    eid = entity_id(label, node_id)
                    link = Link(
                        eid, label, node_id, str(node_id), "name", NAME_SCORE, name
                    )
                    found.append((span, link))
                    break
        words = [w for w in WORD.findall(question.lower()) if w not in STOPWORDS]
        if words:
            rows = self.graph.query(
                f"MATCH (n) SEARCH n IN (FULLTEXT INDEX {FULLTEXT_INDEX} FOR $q "
                f"LIMIT {FULLTEXT_LIMIT}) SCORE AS score "
                "RETURN labels(n)[0] AS label, n.id AS id, n.name AS name",
                {"q": " OR ".join(dict.fromkeys(words))},
            )
            for r in rows:
                if r["label"] == "Runbook":  # matched above, with its id and slug
                    continue
                if span := phrase_span(r["name"], question):
                    eid = entity_id(r["label"], r["id"])
                    link = Link(
                        eid,
                        r["label"],
                        r["id"],
                        r["name"],
                        "name",
                        NAME_SCORE,
                        r["name"],
                    )
                    found.append((span, link))
        attack = [span for span, link in found if link.label in ATTACK_LABELS]
        return [
            link
            for span, link in found
            if link.label not in ATTACK_LABELS
            or not any(
                o[0] <= span[0] and span[1] <= o[1] and o != span for o in attack
            )
        ]

    # 3. fallback: vector cards -> DESCRIBES -> entities ----------------------------

    def by_vector(self, question: str) -> list[Link]:
        if self._retriever is None:
            self._retriever = self.graph.retriever(
                VectorCypherRetriever,
                index_name="card_embedding",
                embedder=self._embedder or QueryEmbedder(),
                retrieval_query=(
                    "MATCH (node)-[:DESCRIBES]->(e) "
                    "RETURN node.id AS card, node.entity_ids[0] AS subject, "
                    "labels(e)[0] AS label, e.id AS id, "
                    "coalesce(e.name, e.title, e.description, toString(e.id)) AS name, "
                    "score"
                ),
                result_formatter=_described,
            )
        result = self._retriever.search(query_text=question, top_k=FALLBACK_CARDS)
        links = []
        for entry in result.items:
            row = entry.metadata
            eid = entity_id(row["label"], row["id"])
            score = row["score"] if eid == row["subject"] else row["score"] / 2
            links.append(
                Link(
                    eid,
                    row["label"],
                    row["id"],
                    str(row["name"]),
                    "vector",
                    round(score, 4),
                    row["card"],
                )
            )
        best: dict[str, Link] = {}
        for link in links:
            if link.entity_id not in best or link.score > best[link.entity_id].score:
                best[link.entity_id] = link
        ranked = sorted(best.values(), key=lambda lk: (-lk.score, lk.entity_id))
        return ranked[:FALLBACK_SEEDS]


def _described(record: neo4j.Record) -> RetrieverResultItem:
    return RetrieverResultItem(content=record["card"], metadata=record.data())
