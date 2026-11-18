"""Schema-aware expansion: the facts around the linked entities, as compact text.

From the linked entities (the seeds) the expansion follows only the ontology's
relationship types (kg.ontology.RELATIONSHIPS without Card and Alert: IN_TACTIC,
SUBTECHNIQUE_OF, MITIGATED_BY, USES, CHILD_OF, DETECTS, COVERS, RUNS_AGENT, OWNED_BY),
in both directions, up to MAX_HOPS hops. Alerts are never listed one by one:
(Rule)<-[:TRIGGERED_BY]-(Alert)-[:RAISED_ON]->(Host) is one aggregated edge ALERTS
between the rule and the host (count, first and last time, source IPs and users),
and counts as one hop. Cards and DESCRIBES are left out.

Fan-out: per node, relationship type and direction, the neighbours that alerts in
the lab touch most are kept first (then by id), CAPS[hop] of them; the line says how
many there are in all.

Every node reached becomes one fact block (an Item of type "facts"): its own
properties, with its to-one relationships (a host's owner and agent, a
sub-technique's parent) written as properties, then one line per relationship group
it expanded. Entities appear as typed ids (Rule:5712), the ids answers cite. Blocks
rank by link score x DECAY^hop, x EVIDENCE_BOOST when alerts touch the node; the
packer keeps them in that order while they fit the budget.
"""

import re
from collections import Counter
from dataclasses import dataclass, field

from kg.client import ReadOnlyGraph
from kg.ontology import RELATIONSHIPS, entity_id
from kg.retrieval import Item
from kg.retrieval.linking import Link
from kg.text import clean_attack_text

MAX_HOPS = 2
CAPS = (10, 5)  # neighbours kept per group when expanding hop 0, hop 1
DECAY = 0.5
EVIDENCE_BOOST = 1.5
NAME_CHARS = 60
TYPES = tuple(
    dict.fromkeys(t for start, t, _ in RELATIONSHIPS if start not in ("Card", "Alert"))
)
ALERTS = "ALERTS"  # the aggregated (Rule)-(Host) edge
# to-one relationships written as properties of the node, not as a line
ATTRIBUTE_EDGES = {
    ("Host", "OWNED_BY", True),
    ("Host", "RUNS_AGENT", True),
    ("Technique", "SUBTECHNIQUE_OF", True),
}
PHRASES = {
    ("IN_TACTIC", True): "tactics",
    ("IN_TACTIC", False): "techniques in this tactic",
    ("SUBTECHNIQUE_OF", True): "parent technique",
    ("SUBTECHNIQUE_OF", False): "sub-techniques",
    ("MITIGATED_BY", True): "mitigations",
    ("MITIGATED_BY", False): "mitigates techniques",
    ("USES", True): "uses techniques",
    ("USES", False): "used by threat groups",
    ("CHILD_OF", True): "parent rules",
    ("CHILD_OF", False): "child rules",
    ("DETECTS", True): "detects techniques",
    ("DETECTS", False): "detected by rules",
    ("COVERS", True): "covers",
    ("COVERS", False): "covered by runbooks",
    ("RUNS_AGENT", True): "Wazuh agent",
    ("RUNS_AGENT", False): "agent of host",
    ("OWNED_BY", True): "owner",
    ("OWNED_BY", False): "owns hosts",
    (ALERTS, True): "alerts per host",
    (ALERTS, False): "alerts per rule",
}

# alerts in the lab that touch a node `m` (for ranking and the fact text)
EVIDENCE = """CASE
  WHEN m:Rule THEN COUNT { (m)<-[:TRIGGERED_BY]-(:Alert) }
  WHEN m:Host THEN COUNT { (m)<-[:RAISED_ON]-(:Alert) }
  WHEN m:Agent THEN COUNT { (m)<-[:RUNS_AGENT]-(:Host)<-[:RAISED_ON]-(:Alert) }
  WHEN m:Team THEN COUNT { (m)<-[:OWNED_BY]-(:Host)<-[:RAISED_ON]-(:Alert) }
  WHEN m:Technique THEN COUNT { (m)<-[:DETECTS]-(:Rule)<-[:TRIGGERED_BY]-(:Alert) }
  WHEN m:Tactic THEN COUNT { MATCH (m)<-[:IN_TACTIC]-(:Technique)<-[:DETECTS]-(:Rule)
                                   <-[:TRIGGERED_BY]-(a:Alert) RETURN DISTINCT a }
  WHEN m:Runbook THEN COUNT { (m)-[:COVERS]->(:Rule)<-[:TRIGGERED_BY]-(:Alert) }
  ELSE 0
END"""

ALERT_STATS = (
    "CALL (m) { OPTIONAL MATCH (m)<-[:RAISED_ON|TRIGGERED_BY]-(a:Alert) "
    "RETURN min(a.timestamp) AS first, max(a.timestamp) AS last }"
)
# per label: the properties of a fact block's first line (m = the node)
HEADERS = {
    "Host": "OPTIONAL MATCH (m)-[:OWNED_BY]->(t:Team) "
    "OPTIONAL MATCH (m)-[:RUNS_AGENT]->(g:Agent) " + ALERT_STATS + " "
    "RETURN m.id AS id, m {.role, .criticality, .should_be_monitored, team: t.id, "
    "agent: g.id, agent_status: g.status, first: first, last: last} AS p",
    "Rule": ALERT_STATS + " RETURN m.id AS id, m {.level, .description, .groups, "
    ".frequency, .timeframe, .status, .if_group, .if_matched_group, first: first, "
    "last: last} AS p",
    "Technique": "OPTIONAL MATCH (m)-[:SUBTECHNIQUE_OF]->(t:Technique) "
    "RETURN m.id AS id, m {.name, .description, parent: t.id, parent_name: t.name} AS p",
    "Tactic": "RETURN m.id AS id, m {.name, .shortname} AS p",
    "Mitigation": "RETURN m.id AS id, m {.name} AS p",
    "ThreatGroup": "RETURN m.id AS id, m {.name, .aliases} AS p",
    "Runbook": "RETURN m.id AS id, m {.title, .description} AS p",
    "Agent": "OPTIONAL MATCH (h:Host)-[:RUNS_AGENT]->(m) "
    "RETURN m.id AS id, m {.name, .status, .last_keep_alive, .os, .version, "
    "host: h.id} AS p",
    "Team": "RETURN m.id AS id, m {.contact} AS p",
}


@dataclass
class Group:
    type: str
    out: bool  # the node is the start of the relationship
    total: int
    kept: list[tuple[str, dict]]  # (neighbour entity id, edge properties)


@dataclass
class Node:
    label: str
    id: object
    hop: int
    base: float  # link score x DECAY^hop
    alerts: int = 0
    props: dict = field(default_factory=dict)
    groups: list[Group] = field(default_factory=list)

    @property
    def eid(self) -> str:
        return entity_id(self.label, self.id)

    @property
    def score(self) -> float:
        return self.base * (EVIDENCE_BOOST if self.alerts else 1.0)


class Expander:
    def __init__(self, graph: ReadOnlyGraph, max_hops: int = MAX_HOPS) -> None:
        self.graph = graph
        self.max_hops = max_hops
        self.last_nodes: dict[str, Node] = {}

    def items(self, links: list[Link]) -> list[Item]:
        """One fact block per node within max_hops of the links, best first."""
        nodes = {
            link.entity_id: Node(link.label, link.id, 0, link.score) for link in links
        }
        frontier = list(nodes.values())
        for hop in range(self.max_hops):
            frontier = self._expand(frontier, nodes, hop)
        self._fill(nodes)
        self.last_nodes = nodes
        ranked = sorted(nodes.values(), key=lambda n: (-n.score, -n.alerts, n.eid))
        return [self._item(node, nodes) for node in ranked]

    # graph -> nodes and groups ------------------------------------------------------

    def _expand(
        self, frontier: list[Node], nodes: dict[str, Node], hop: int
    ) -> list[Node]:
        rows = self._neighbours(frontier) + self._alert_edges(frontier)
        grouped: dict[tuple[str, str, bool], list[dict]] = {}
        for row in rows:
            grouped.setdefault((row["src"], row["type"], row["out"]), []).append(row)
        reached = []
        for (src, rtype, out), group in grouped.items():
            group.sort(key=lambda r: (-r["alerts"], str(r["id"])))
            kept = group[: CAPS[min(hop, len(CAPS) - 1)]]
            parent = nodes[src]
            parent.groups.append(
                Group(rtype, out, len(group), [(r["eid"], r["props"]) for r in kept])
            )
            for r in kept:
                base = parent.base * DECAY
                if r["eid"] not in nodes:
                    nodes[r["eid"]] = Node(
                        r["label"], r["id"], hop + 1, base, r["alerts"]
                    )
                    reached.append(nodes[r["eid"]])
                elif nodes[r["eid"]].hop > 0:
                    nodes[r["eid"]].base = max(nodes[r["eid"]].base, base)
        return reached

    def _neighbours(self, frontier: list[Node]) -> list[dict]:
        rows = []
        for label, ids in _by_label(frontier).items():
            for r in self.graph.query(
                f"UNWIND $ids AS id MATCH (n:{label} {{id: id}})-[r:{'|'.join(TYPES)}]-(m) "
                "RETURN n.id AS src, type(r) AS type, startNode(r) = n AS out, "
                "labels(m)[0] AS label, m.id AS id, properties(r) AS props, "
                f"{EVIDENCE} AS alerts",
                {"ids": ids},
            ):
                rows.append(
                    {
                        **r,
                        "src": entity_id(label, r["src"]),
                        "eid": entity_id(r["label"], r["id"]),
                    }
                )
        return rows

    def _alert_edges(self, frontier: list[Node]) -> list[dict]:
        ids = _by_label(frontier)
        if not ids.get("Host") and not ids.get("Rule"):
            return []
        rows = []
        for r in self.graph.query(
            "MATCH (h:Host)<-[:RAISED_ON]-(a:Alert)-[:TRIGGERED_BY]->(r:Rule) "
            "WHERE h.id IN $hosts OR r.id IN $rules "
            "RETURN h.id AS host, r.id AS rule, count(a) AS alerts, "
            "min(a.timestamp) AS first, max(a.timestamp) AS last, "
            "collect(a.srcip) AS srcips, collect(a.srcuser) AS srcusers, "
            "collect(a.dstuser) AS dstusers",
            {"hosts": ids.get("Host", []), "rules": ids.get("Rule", [])},
        ):
            props = {
                "alerts": r["alerts"],
                "first": r["first"],
                "last": r["last"],
                "srcips": Counter(r["srcips"]),
                "users": Counter(r["srcusers"] + r["dstusers"]),
            }
            if r["host"] in ids.get("Host", []):
                rows.append(_edge("Host", r["host"], False, "Rule", r["rule"], props))
            if r["rule"] in ids.get("Rule", []):
                rows.append(_edge("Rule", r["rule"], True, "Host", r["host"], props))
        return rows

    def _fill(self, nodes: dict[str, Node]) -> None:
        """Header properties and alert counts of every node."""
        for label, ids in _by_label(list(nodes.values())).items():
            for r in self.graph.query(
                f"UNWIND $ids AS id MATCH (m:{label} {{id: id}}) "
                f"WITH m, {EVIDENCE} AS alerts {HEADERS[label]}, alerts",
                {"ids": ids},
            ):
                node = nodes[entity_id(label, r["id"])]
                node.props, node.alerts = r["p"], r["alerts"]

    # nodes -> text ------------------------------------------------------------------

    def _item(self, node: Node, nodes: dict[str, Node]) -> Item:
        text, mentioned = header(node)
        lines = [text]
        for group in node.groups:
            if (node.label, group.type, group.out) in ATTRIBUTE_EDGES:
                continue
            lines.append(group_line(group, nodes))
            mentioned += [eid for eid, _ in group.kept]
        ids = list(dict.fromkeys([node.eid, *mentioned]))
        return Item(
            f"facts/{node.eid}", "facts", ids, round(node.score, 4), "\n".join(lines)
        )


def _by_label(nodes: list[Node]) -> dict[str, list]:
    out: dict[str, list] = {}
    for node in nodes:
        out.setdefault(node.label, []).append(node.id)
    return out


def _edge(src_label, src_id, out, label, node_id, props) -> dict:
    return {
        "src": entity_id(src_label, src_id),
        "type": ALERTS,
        "out": out,
        "label": label,
        "id": node_id,
        "eid": entity_id(label, node_id),
        "props": props,
        "alerts": props["alerts"],
    }


def when(ts: str | None) -> str:
    """`2026-10-25T05:12:03.123Z` -> `2026-10-25 05:12` (UTC)."""
    return ts[:16].replace("T", " ") if ts else "?"


def first_sentence(text: str | None, limit: int = 200) -> str:
    text = re.sub(r"\s+", " ", clean_attack_text(text))
    sentence = re.split(r"(?<=[.!?])\s", text, maxsplit=1)[0]
    return sentence if len(sentence) <= limit else sentence[: limit - 1] + "…"


def _alerts(node: Node) -> str:
    p = node.props
    if not node.alerts:
        return "none"
    span = f" ({when(p['first'])} to {when(p['last'])} UTC)" if p.get("first") else ""
    return f"{node.alerts}{span}"


def header(node: Node) -> tuple[str, list[str]]:
    """The node's first line and the entity ids it mentions."""
    p, eid, mentioned = node.props, node.eid, []
    if node.label == "Host":
        parts = [
            f"{eid}: host, {p.get('role')}, criticality {p.get('criticality')}",
            "should be monitored by Wazuh"
            if p.get("should_be_monitored")
            else "not required to be monitored by Wazuh",
        ]
        if p.get("team"):
            parts.append(f"owner {entity_id('Team', p['team'])}")
            mentioned.append(entity_id("Team", p["team"]))
        if p.get("agent"):
            parts.append(
                f"Wazuh agent {entity_id('Agent', p['agent'])} ({p['agent_status']})"
            )
            mentioned.append(entity_id("Agent", p["agent"]))
        else:
            parts.append("Wazuh agent: none")
        parts.append(f"alerts in the lab: {_alerts(node)}")
        return "; ".join(parts) + ".", mentioned
    if node.label == "Rule":
        description = (p.get("description") or "").rstrip(".")
        parts = [f"{eid}: Wazuh rule, level {p.get('level')}: {description}"]
        if p.get("groups"):
            parts.append(f"groups {', '.join(p['groups'])}")
        if p.get("frequency"):
            parts.append(
                f"correlation: fires after {p['frequency']} matches within "
                f"{p.get('timeframe')} s"
            )
        for key, what in (
            ("if_group", "on rule group"),
            ("if_matched_group", "after rule group"),
        ):
            if p.get(key):
                parts.append(f"fires {what} {p[key]}")
        if p.get("status") and p["status"] != "enabled":
            parts.append(f"status {p['status']}")
        parts.append(f"alerts in the lab: {_alerts(node)}")
        return "; ".join(parts) + ".", mentioned
    if node.label == "Technique":
        text = f"{eid}: ATT&CK technique {p.get('name')}"
        if p.get("parent"):
            parent = entity_id("Technique", p["parent"])
            text += f", sub-technique of {parent} ({p.get('parent_name')})"
            mentioned.append(parent)
        text += f"; alerts of its detecting rules in the lab: {node.alerts or 'none'}."
        return f"{text} {first_sentence(p.get('description'))}", mentioned
    if node.label == "Tactic":
        return (
            f"{eid}: ATT&CK tactic {p.get('name')} ({p.get('shortname')}); alerts of "
            f"its techniques' rules in the lab: {node.alerts or 'none'}.",
            mentioned,
        )
    if node.label == "Mitigation":
        return f"{eid}: ATT&CK mitigation {p.get('name')}.", mentioned
    if node.label == "ThreatGroup":
        aliases = ", ".join(a for a in (p.get("aliases") or []) if a != p.get("name"))
        return f"{eid}: threat group {p.get('name')}" + (
            f" (aliases {aliases})." if aliases else "."
        ), mentioned
    if node.label == "Runbook":
        return (
            f'{eid}: runbook "{p.get("title")}": {p.get("description")} Alerts of the '
            f"rules it covers: {node.alerts or 'none'}.",
            mentioned,
        )
    if node.label == "Agent":
        text = (
            f"{eid}: Wazuh agent {p.get('name')}, status {p.get('status')}, last "
            f"keepalive {p.get('last_keep_alive')}, OS {p.get('os')}, version "
            f"{p.get('version')}"
        )
        if p.get("host"):
            text += f", on {entity_id('Host', p['host'])}"
            mentioned.append(entity_id("Host", p["host"]))
        return text + ".", mentioned
    if node.label == "Team":
        return (
            f"{eid}: team, contact {p.get('contact')}; alerts on its hosts: "
            f"{node.alerts or 'none'}.",
            mentioned,
        )
    return f"{eid}.", mentioned


def short_name(eid: str, nodes: dict[str, Node]) -> str:
    node = nodes.get(eid)
    if node is None:
        return ""
    p = node.props
    name = p.get("name") or p.get("title") or p.get("description") or ""
    if node.label in ("Host", "Team") or not name:
        return ""
    name = name if len(name) <= NAME_CHARS else name[: NAME_CHARS - 1] + "…"
    return f" ({name})"


def _top(counter: Counter, n: int = 3) -> str:
    items = sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))
    shown = ", ".join(f"{k} ({c})" for k, c in items[:n])
    return shown + (f" +{len(items) - n} more" if len(items) > n else "")


def group_line(group: Group, nodes: dict[str, Node]) -> str:
    """`- detected by rules (DETECTS, 64; top 5 by alerts): Rule:5712 (…), …`"""
    phrase = PHRASES[(group.type, group.out)]
    count = f"{group.total}" + (
        f", top {len(group.kept)} by alerts" if group.total > len(group.kept) else ""
    )
    parts = []
    for eid, props in group.kept:
        text = eid + short_name(eid, nodes)
        if group.type == ALERTS:
            text += (
                f": {props['alerts']} alerts, {when(props['first'])} to "
                f"{when(props['last'])}"
            )
            if props["srcips"]:
                text += f", source IPs {_top(props['srcips'])}"
            if props["users"]:
                text += f", users {_top(props['users'])}"
        else:
            if props.get("via"):
                text += f" via {'/'.join(props['via'])}"
            if props.get("mapped_from"):
                text += f" (the ruleset names the revoked id {props['mapped_from']})"
            if nodes.get(eid) and nodes[eid].alerts and group.type != "OWNED_BY":
                text += f", {nodes[eid].alerts} alerts"
        parts.append(text)
    arrow = "" if group.out else " ←"
    return f"- {phrase} ({group.type}{arrow}, {count}): " + "; ".join(parts)
