"""Text corpus ("cards") generated from the graph, for every text-based strategy.

`uv run kg corpus` writes kg/data/corpus/cards.jsonl (committed); the same graph
gives the same bytes. Each card has a stable `id` (`rule/5712`), a `type`,
`entity_ids` (typed graph ids, `Rule:5712`, the card's subject first: the nodes
whose facts the text states) and `text`.

Texts come from validated, structured graph properties only, never raw logs:
alerts are aggregated per host and day (counts per rule, source IPs and user
names, all validated in kg.etl.fields); a runbook card adds the OKF body of its
file. ATT&CK descriptions lose their `(Citation: …)` markers, links and HTML tags.

Scope, one focused corpus for a fair comparison: the whole runtime layer (teams,
hosts with their agents, alert activity), the rules that fired plus their
CHILD_OF ancestors, the techniques those rules detect plus parent techniques,
those techniques' tactics and mitigations, and the runbooks.
"""

import hashlib
import json
import re
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path

from wazuh_mcp.knowledge import bundle_root, load_bundle, parse_document

from kg.etl import LoadError, attack, runbooks

ROOT = Path(__file__).resolve().parents[2]
CORPUS_FILE = Path(__file__).resolve().parents[1] / "data" / "corpus" / "cards.jsonl"
# card types in file order
CARD_TYPES = (
    "host",
    "team",
    "agent",
    "activity",
    "rule",
    "technique",
    "tactic",
    "mitigation",
    "runbook",
)
LABEL_OF_TYPE = {
    "host": "Host",
    "team": "Team",
    "agent": "Agent",
    "activity": "Host",
    "rule": "Rule",
    "technique": "Technique",
    "tactic": "Tactic",
    "mitigation": "Mitigation",
    "runbook": "Runbook",
}
ENTITY_LABELS = (
    "Host",
    "Team",
    "Agent",
    "Rule",
    "Technique",
    "Tactic",
    "Mitigation",
    "Runbook",
)


@dataclass(frozen=True)
class Card:
    id: str
    type: str
    entity_ids: list[str]
    text: str


def entity_id(label: str, node_id) -> str:
    """Typed graph id: `id` is unique per label only (Rule 5712, Host lab-db-01)."""
    return f"{label}:{node_id}"


def parse_entity_id(eid: str) -> tuple[str, object]:
    """`Rule:5712` -> ("Rule", 5712); Rule ids are integers in the graph."""
    label, sep, node_id = eid.partition(":")
    if not sep or label not in ENTITY_LABELS or not node_id:
        raise ValueError(f"not an entity id: {eid!r}")
    return label, int(node_id) if label == "Rule" else node_id


# --- graph -> tables (read-only queries) -------------------------------------------


@dataclass
class View:
    """What the cards are built from: plain rows, read from the graph."""

    teams: list[dict] = field(default_factory=list)
    hosts: list[dict] = field(default_factory=list)  # + team, agent (map or null)
    agents: list[dict] = field(default_factory=list)  # + host (or null)
    alerts: list[dict] = field(default_factory=list)  # host, rule, timestamp, ...
    rules: list[dict] = field(default_factory=list)  # in scope
    child_of: list[dict] = field(default_factory=list)  # child, parent, via
    detects: list[dict] = field(default_factory=list)  # rule, technique, mapped_from
    detecting_rules: dict = field(default_factory=dict)  # technique -> all rules
    techniques: list[dict] = field(default_factory=list)  # in scope
    subtechnique_of: list[dict] = field(default_factory=list)  # sub, parent
    in_tactic: list[dict] = field(default_factory=list)  # technique, tactic
    tactics: list[dict] = field(default_factory=list)
    mitigated_by: list[dict] = field(default_factory=list)  # technique, mitigation, ...
    mitigations: list[dict] = field(default_factory=list)
    runbooks: list[dict] = field(default_factory=list)  # + body
    covers: list[dict] = field(default_factory=list)  # runbook, label, id


SCOPE_RULES = """
MATCH (:Alert)-[:TRIGGERED_BY]->(fired:Rule)
WITH DISTINCT fired
MATCH (fired)-[:CHILD_OF*0..]->(r:Rule)
RETURN DISTINCT r.id AS id
"""


def fetch(graph) -> View:
    q = graph.query
    view = View()
    view.teams = [r["t"] for r in q("MATCH (t:Team) RETURN t {.id, .contact} AS t")]
    view.hosts = [
        r["h"]
        for r in q(
            "MATCH (h:Host) OPTIONAL MATCH (h)-[:OWNED_BY]->(t:Team) "
            "OPTIONAL MATCH (h)-[:RUNS_AGENT]->(a:Agent) "
            "RETURN h {.id, .role, .criticality, .should_be_monitored, team: t.id, "
            "agent: CASE WHEN a IS NULL THEN null ELSE a {.id, .name, .status, .os, "
            ".version, .last_keep_alive} END} AS h"
        )
    ]
    view.agents = [
        r["a"]
        for r in q(
            "MATCH (a:Agent) OPTIONAL MATCH (h:Host)-[:RUNS_AGENT]->(a) "
            "RETURN a {.id, .name, .status, .os, .version, .last_keep_alive, "
            "host: h.id} AS a"
        )
    ]
    view.alerts = q(
        "MATCH (h:Host)<-[:RAISED_ON]-(a:Alert)-[:TRIGGERED_BY]->(r:Rule) "
        "RETURN h.id AS host, r.id AS rule, a.timestamp AS timestamp, "
        "a.srcip AS srcip, a.srcuser AS srcuser, a.dstuser AS dstuser"
    )
    rule_ids = [r["id"] for r in q(SCOPE_RULES)]
    view.rules = q(
        "MATCH (r:Rule) WHERE r.id IN $ids RETURN r.id AS id, r.level AS level, "
        "r.description AS description, r.groups AS groups, r.filename AS filename, "
        "r.status AS status, r.if_group AS if_group, "
        "r.if_matched_group AS if_matched_group, r.frequency AS frequency, "
        "r.timeframe AS timeframe, r.source_version AS version",
        {"ids": rule_ids},
    )
    view.child_of = q(
        "MATCH (r:Rule)-[c:CHILD_OF]->(p:Rule) WHERE r.id IN $ids "
        "RETURN r.id AS child, p.id AS parent, c.via AS via",
        {"ids": rule_ids},
    )
    view.detects = q(
        "MATCH (r:Rule)-[d:DETECTS]->(t:Technique) WHERE r.id IN $ids "
        "RETURN r.id AS rule, t.id AS technique, d.mapped_from AS mapped_from",
        {"ids": rule_ids},
    )
    detected = sorted({r["technique"] for r in view.detects})
    technique_ids = sorted(
        set(detected)
        | {
            r["parent"]
            for r in q(
                "MATCH (t:Technique)-[:SUBTECHNIQUE_OF]->(p:Technique) "
                "WHERE t.id IN $ids RETURN p.id AS parent",
                {"ids": detected},
            )
        }
    )
    view.detecting_rules = {
        r["technique"]: r["rules"]
        for r in q(
            "MATCH (r:Rule)-[:DETECTS]->(t:Technique) WHERE t.id IN $ids "
            "RETURN t.id AS technique, collect(r.id) AS rules",
            {"ids": technique_ids},
        )
    }
    view.techniques = q(
        "MATCH (t:Technique) WHERE t.id IN $ids RETURN t.id AS id, t.name AS name, "
        "t.description AS description, t.is_subtechnique AS is_subtechnique, "
        "t.platforms AS platforms",
        {"ids": technique_ids},
    )
    view.subtechnique_of = q(
        "MATCH (t:Technique)-[:SUBTECHNIQUE_OF]->(p:Technique) "
        "WHERE t.id IN $ids AND p.id IN $ids RETURN t.id AS sub, p.id AS parent",
        {"ids": technique_ids},
    )
    view.in_tactic = q(
        "MATCH (t:Technique)-[:IN_TACTIC]->(ta:Tactic) WHERE t.id IN $ids "
        "RETURN t.id AS technique, ta.id AS tactic",
        {"ids": technique_ids},
    )
    tactic_ids = sorted({r["tactic"] for r in view.in_tactic})
    view.tactics = q(
        "MATCH (t:Tactic) WHERE t.id IN $ids RETURN t.id AS id, t.name AS name, "
        "t.shortname AS shortname, t.description AS description",
        {"ids": tactic_ids},
    )
    view.mitigated_by = q(
        "MATCH (t:Technique)-[m:MITIGATED_BY]->(mi:Mitigation) WHERE t.id IN $ids "
        "RETURN t.id AS technique, mi.id AS mitigation, m.description AS description",
        {"ids": technique_ids},
    )
    mitigation_ids = sorted({r["mitigation"] for r in view.mitigated_by})
    view.mitigations = q(
        "MATCH (m:Mitigation) WHERE m.id IN $ids RETURN m.id AS id, m.name AS name, "
        "m.description AS description",
        {"ids": mitigation_ids},
    )
    view.runbooks = q(
        "MATCH (b:Runbook) RETURN b.id AS id, b.title AS title, "
        "b.description AS description, b.path AS path, b.status AS status, "
        "b.trust AS trust, b.source_version AS source_version"
    )
    view.covers = q(
        "MATCH (b:Runbook)-[:COVERS]->(x:Rule|Technique) "
        "RETURN b.id AS runbook, head(labels(x)) AS label, x.id AS id"
    )
    _check_runbook_files(view.runbooks)
    for book in view.runbooks:
        _, body = parse_document((ROOT / book["path"]).read_text(encoding="utf-8"))
        book["body"] = body
    return view


def _check_runbook_files(rows: list[dict]) -> None:
    """The runbook files are the ones the Runbook nodes were loaded from."""
    if not rows:
        return
    concepts = [c for c in load_bundle(bundle_root()) if runbooks.is_runbook(c)]
    on_disk = runbooks.bundle_version(concepts)
    loaded = {r["source_version"] for r in rows}
    if loaded != {on_disk}:
        raise LoadError(
            f"knowledge/ runbooks are {on_disk}, the graph has {sorted(loaded)}; "
            "run `uv run kg load runbooks`"
        )


# --- tables -> cards (pure) --------------------------------------------------------

CITATION = re.compile(r"\s*\(Citation:[^)]*\)")
MD_LINK = re.compile(r"\[([^\]]+)\]\([^)]*\)")
HTML_TAG = re.compile(r"</?[A-Za-z][^>]*>")


def clean_attack_text(text: str | None) -> str:
    """ATT&CK prose without citation markers, markdown links and HTML tags."""
    text = CITATION.sub("", text or "")
    text = MD_LINK.sub(r"\1", text)
    text = HTML_TAG.sub("", text)
    lines = [line.rstrip() for line in text.strip().splitlines()]
    return re.sub(r"\n{3,}", "\n\n", "\n".join(lines))


def _sentence(text: str | None) -> str:
    text = (text or "").strip()
    return text if text.endswith((".", "!", "?")) else text + "."


def _uniq(ids: list[str]) -> list[str]:
    return list(dict.fromkeys(ids))


def _count_list(counts: Counter) -> str:
    items = sorted(counts.items(), key=lambda kv: (-kv[1], str(kv[0])))
    return ", ".join(f"{k} ({n} alert{'s' * (n != 1)})" for k, n in items)


def build(view: View, attack_version: str = attack.ATTACK_VERSION) -> list[Card]:
    rules = {r["id"]: r for r in view.rules}
    techniques = {t["id"]: t for t in view.techniques}
    tactics = {t["id"]: t for t in view.tactics}
    mitigations = {m["id"]: m for m in view.mitigations}
    books = {b["id"]: b for b in view.runbooks}

    def tname(tid: str) -> str:
        return f"{tid} {techniques[tid]['name']}" if tid in techniques else tid

    def rdesc(rid: int) -> str:
        return f"{rid} ({rules[rid]['description']})" if rid in rules else str(rid)

    parents = defaultdict(list)
    for row in sorted(view.child_of, key=lambda r: (r["child"], r["parent"])):
        parents[row["child"]].append(row)
    rule_techniques = defaultdict(list)
    for row in sorted(view.detects, key=lambda r: (r["rule"], r["technique"])):
        rule_techniques[row["rule"]].append(row)
    covers_rule, covers_technique = defaultdict(list), defaultdict(list)
    book_rules, book_techniques = defaultdict(list), defaultdict(list)
    for row in sorted(view.covers, key=lambda r: (r["runbook"], str(r["id"]))):
        if row["label"] == "Rule":
            covers_rule[row["id"]].append(row["runbook"])
            book_rules[row["runbook"]].append(row["id"])
        else:
            covers_technique[row["id"]].append(row["runbook"])
            book_techniques[row["runbook"]].append(row["id"])
    for ids in book_rules.values():
        ids.sort()
    sub_of = {r["sub"]: r["parent"] for r in view.subtechnique_of}
    subs = defaultdict(list)
    for sub, parent in sorted(sub_of.items()):
        subs[parent].append(sub)
    technique_tactics = defaultdict(list)
    tactic_techniques = defaultdict(list)
    for row in sorted(view.in_tactic, key=lambda r: (r["technique"], r["tactic"])):
        technique_tactics[row["technique"]].append(row["tactic"])
        tactic_techniques[row["tactic"]].append(row["technique"])
    technique_mitigations = defaultdict(list)
    mitigation_techniques = defaultdict(list)
    for row in sorted(
        view.mitigated_by, key=lambda r: (r["technique"], r["mitigation"])
    ):
        technique_mitigations[row["technique"]].append(row["mitigation"])
        mitigation_techniques[row["mitigation"]].append(row)
    fired = {a["rule"] for a in view.alerts}

    cards: list[Card] = []

    # hosts, teams, agents
    for host in sorted(view.hosts, key=lambda h: h["id"]):
        ids = [entity_id("Host", host["id"])]
        lines = [f"Host {host['id']}: {host.get('role') or 'role unknown'}."]
        lines.append(f"Criticality: {host.get('criticality') or 'unknown'}.")
        team = next((t for t in view.teams if t["id"] == host.get("team")), None)
        if team:
            lines.append(f"Owner: {team['id']} (contact {team.get('contact')}).")
            ids.append(entity_id("Team", team["id"]))
        else:
            lines.append("Owner: none in the inventory.")
        lines.append(
            "Monitoring: should be monitored by Wazuh."
            if host.get("should_be_monitored")
            else "Monitoring: not required to be monitored by Wazuh."
        )
        agent = host.get("agent")
        if agent:
            ids.append(entity_id("Agent", agent["id"]))
            lines.append(_agent_line(agent))
        else:
            lines.append("Wazuh agent: none (no Wazuh agent runs on this host).")
        cards.append(Card(f"host/{host['id']}", "host", ids, "\n".join(lines)))

    for team in sorted(view.teams, key=lambda t: t["id"]):
        owned = sorted(
            (h for h in view.hosts if h.get("team") == team["id"]),
            key=lambda h: h["id"],
        )
        hosts = "; ".join(
            f"{h['id']} ({h.get('role')}, criticality {h.get('criticality')})"
            for h in owned
        )
        text = (
            f"Team {team['id']}, contact {team.get('contact')}.\n"
            f"Owns {len(owned)} host{'s' * (len(owned) != 1)}: {hosts or 'none'}."
        )
        ids = [entity_id("Team", team["id"])] + [
            entity_id("Host", h["id"]) for h in owned
        ]
        cards.append(Card(f"team/{team['id']}", "team", ids, text))

    for agent in sorted(view.agents, key=lambda a: a["id"]):
        if agent.get("host"):  # described on its host's card
            continue
        text = (
            f"Wazuh agent {agent['id']} ({agent.get('name')}), not an inventory host.\n"
            + _agent_line(agent)
        )
        cards.append(
            Card(
                f"agent/{agent['id']}", "agent", [entity_id("Agent", agent["id"])], text
            )
        )

    # alert activity per host and day
    days = defaultdict(list)
    for alert in view.alerts:
        days[(alert["host"], alert["timestamp"][:10])].append(alert)
    for (host, day), alerts in sorted(days.items()):
        times = sorted(a["timestamp"][11:19] for a in alerts)
        per_rule = Counter(a["rule"] for a in alerts)
        ids = [entity_id("Host", host)]
        lines = [
            f"Alert activity on host {host} on {day} (UTC): {len(alerts)} alerts "
            f"between {times[0]} and {times[-1]}.",
            "Alerts per rule:",
        ]
        for rid, n in sorted(per_rule.items(), key=lambda kv: (-kv[1], kv[0])):
            rule = rules[rid]
            line = (
                f"- rule {rid} (level {rule['level']}), {n} alert{'s' * (n != 1)}: "
                f"{_sentence(rule['description'])}"
            )
            techs = [row["technique"] for row in rule_techniques[rid]]
            if techs:
                line += f" Techniques: {', '.join(tname(t) for t in techs)}."
            lines.append(line)
            ids.append(entity_id("Rule", rid))
            ids += [entity_id("Technique", t) for t in techs]
        for key, label in (
            ("srcip", "Source IPs"),
            ("srcuser", "Source users"),
            ("dstuser", "Destination users"),
        ):
            seen = Counter(a[key] for a in alerts if a.get(key))
            if seen:
                lines.append(f"{label}: {_count_list(seen)}.")
        cards.append(
            Card(f"activity/{host}/{day}", "activity", _uniq(ids), "\n".join(lines))
        )

    # rules
    for rid in sorted(rules):
        rule = rules[rid]
        ids = [entity_id("Rule", rid)]
        lines = [
            f"Wazuh rule {rid}, level {rule['level']} (Wazuh {rule.get('version')} "
            f"ruleset, file {rule.get('filename')}): {_sentence(rule['description'])}"
        ]
        if rule.get("status") and rule["status"] != "enabled":
            lines.append(f"Status: {rule['status']}.")
        lines.append(f"Groups: {', '.join(rule.get('groups') or []) or 'none'}.")
        for row in parents[rid]:
            via = ", ".join(row.get("via") or [])
            line = f"Parent rule: {rdesc(row['parent'])}, via {via}"
            if "if_matched_sid" in (row.get("via") or []) and rule.get("frequency"):
                line += (
                    f": fires when the parent matched {rule['frequency']} times "
                    f"within {rule.get('timeframe')} s"
                )
            lines.append(line + ".")
            ids.append(entity_id("Rule", row["parent"]))
        if rule.get("if_group") or rule.get("if_matched_group"):
            parts = []
            if rule.get("if_matched_group"):
                parts.append(f"after rule group {rule['if_matched_group']} matched")
                if rule.get("timeframe"):
                    parts[-1] += f" within {rule['timeframe']} s"
            if rule.get("if_group"):
                parts.append(f"on rule group {rule['if_group']}")
            lines.append(f"Fires {' and '.join(parts)}.")
        if not parents[rid] and not (
            rule.get("if_group") or rule.get("if_matched_group")
        ):
            lines.append("Parent rule: none.")
        techs = rule_techniques[rid]
        if techs:
            names = []
            for row in techs:
                name = tname(row["technique"])
                if row.get("mapped_from"):
                    name += f" (the ruleset names the revoked id {row['mapped_from']})"
                names.append(name)
                ids.append(entity_id("Technique", row["technique"]))
            lines.append(f"ATT&CK techniques: {'; '.join(names)}.")
        else:
            lines.append("ATT&CK techniques: none.")
        if covers_rule[rid]:
            lines.append(
                "Runbooks: "
                + "; ".join(f"{b} ({books[b]['title']})" for b in covers_rule[rid])
                + "."
            )
            ids += [entity_id("Runbook", b) for b in covers_rule[rid]]
        cards.append(Card(f"rule/{rid}", "rule", _uniq(ids), "\n".join(lines)))

    # techniques
    for tid in sorted(techniques):
        tech = techniques[tid]
        ids = [entity_id("Technique", tid)]
        lines = [
            f"ATT&CK technique {tid} {tech['name']} (MITRE ATT&CK Enterprise {attack_version})."
        ]
        tactic_ids = technique_tactics[tid]
        lines.append(
            "Tactics: "
            + ", ".join(f"{tactics[t]['name']} ({t})" for t in tactic_ids)
            + "."
        )
        ids += [entity_id("Tactic", t) for t in tactic_ids]
        if tid in sub_of:
            lines.append(f"Sub-technique of {tname(sub_of[tid])}.")
            ids.append(entity_id("Technique", sub_of[tid]))
        if subs[tid]:
            lines.append(
                f"Sub-techniques in this corpus: {', '.join(tname(s) for s in subs[tid])}."
            )
            ids += [entity_id("Technique", s) for s in subs[tid]]
        detecting = sorted(view.detecting_rules.get(tid, []))
        fired_rules = [r for r in detecting if r in fired]
        lines.append(
            f"Wazuh rules that detect it: {len(detecting)} in the ruleset; fired in "
            f"the lab: {'; '.join(rdesc(r) for r in fired_rules) or 'none'}."
        )
        ids += [entity_id("Rule", r) for r in fired_rules]
        books_here = covers_technique[tid]
        line = "Runbooks: " + (
            "; ".join(f"{b} ({books[b]['title']})" for b in books_here) or "none"
        )
        if not books_here and tid in sub_of and covers_technique[sub_of[tid]]:
            parent_books = covers_technique[sub_of[tid]]
            line += (
                f" (its parent {sub_of[tid]} is covered by {', '.join(parent_books)})"
            )
            books_here = parent_books
        lines.append(line + ".")
        ids += [entity_id("Runbook", b) for b in books_here]
        mits = technique_mitigations[tid]
        lines.append(
            "Mitigations: "
            + ("; ".join(f"{m} {mitigations[m]['name']}" for m in mits) or "none")
            + "."
        )
        ids += [entity_id("Mitigation", m) for m in mits]
        lines.append(f"Description: {clean_attack_text(tech.get('description'))}")
        cards.append(
            Card(f"technique/{tid}", "technique", _uniq(ids), "\n".join(lines))
        )

    # tactics
    for taid in sorted(tactics):
        tactic = tactics[taid]
        techs = sorted(tactic_techniques[taid])
        text = (
            f"ATT&CK tactic {taid} {tactic['name']} ({tactic.get('shortname')}).\n"
            f"Techniques of this tactic in the corpus: "
            f"{', '.join(tname(t) for t in techs)}.\n"
            f"Description: {clean_attack_text(tactic.get('description'))}"
        )
        ids = [entity_id("Tactic", taid)] + [entity_id("Technique", t) for t in techs]
        cards.append(Card(f"tactic/{taid}", "tactic", ids, text))

    # mitigations
    for mid in sorted(mitigations):
        mitigation = mitigations[mid]
        rows = mitigation_techniques[mid]
        lines = [
            f"ATT&CK mitigation {mid} {mitigation['name']}.",
            "Mitigates these techniques of the corpus:",
        ]
        for row in rows:
            how = clean_attack_text(row.get("description")).replace("\n", " ")
            lines.append(f"- {tname(row['technique'])}: {how}")
        lines.append(f"Description: {clean_attack_text(mitigation.get('description'))}")
        ids = [entity_id("Mitigation", mid)] + [
            entity_id("Technique", row["technique"]) for row in rows
        ]
        cards.append(Card(f"mitigation/{mid}", "mitigation", ids, "\n".join(lines)))

    # runbooks
    for bid in sorted(books):
        book = books[bid]
        rule_ids, tech_ids = book_rules[bid], book_techniques[bid]
        lines = [
            f"Runbook {bid}: {book['title']}. {book.get('description') or ''}".rstrip(),
            f"Status {book.get('status')}, trust {book.get('trust')} (OKF knowledge bundle).",
            "Covers Wazuh rules: " + (", ".join(map(str, rule_ids)) or "none") + ".",
            "Covers ATT&CK techniques: "
            + (", ".join(tname(t) for t in tech_ids) or "none")
            + ".",
            book["body"].strip(),
        ]
        ids = (
            [entity_id("Runbook", bid)]
            + [entity_id("Rule", r) for r in rule_ids]
            + [entity_id("Technique", t) for t in tech_ids]
        )
        cards.append(Card(f"runbook/{bid}", "runbook", ids, "\n".join(lines)))

    order = {t: i for i, t in enumerate(CARD_TYPES)}
    cards.sort(key=lambda c: order[c.type])  # stable: keeps the id order per type
    if len({c.id for c in cards}) != len(cards):
        raise LoadError("duplicate card ids")
    return cards


def _agent_line(agent: dict) -> str:
    return (
        f"Wazuh agent: {agent['id']}, status {agent.get('status')}, last keepalive "
        f"{agent.get('last_keep_alive')}, OS {agent.get('os')}, agent version "
        f"{agent.get('version')}."
    )


# --- file --------------------------------------------------------------------------


def dumps(cards: list[Card]) -> str:
    """One card per line, keys in a fixed order; UTF-8."""
    return "".join(json.dumps(asdict(c), ensure_ascii=False) + "\n" for c in cards)


def loads(text: str) -> list[Card]:
    return [Card(**json.loads(line)) for line in text.splitlines() if line.strip()]


def version(text: str) -> str:
    """Corpus version: `sha256:` + the first 12 hex of the file's SHA-256."""
    return f"sha256:{hashlib.sha256(text.encode()).hexdigest()[:12]}"


def generate(graph) -> list[Card]:
    return build(fetch(graph))
