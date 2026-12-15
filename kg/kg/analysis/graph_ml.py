"""Graph ML on the KG: missing runbook coverage as link prediction (docs/graph-ml.md).

A runbook COVERS rules and, separately, techniques; a rule DETECTS techniques. The
finding `detected_technique_without_runbook` looks only at the technique-level edges.
Here the missing Runbook-COVERS->Technique edges are predicted from the rules a runbook
and a technique share: common neighbours, Adamic-Adar and resource allocation on the
undirected graph of COVERS and DETECTS edges (networkx). Leave-one-out on the declared
edges evaluates the scores against three baselines. PageRank on the lab subgraph is
computed too, and reported as a negative result.

`uv run kg analysis graph-ml` reads the graph once through ReadOnlyGraph and writes
docs/data/graph-ml.json: the extract the computation needs ("graph") and its "results".
docs/graph-ml.md and docs/figures/graph-ml.png are made from that file alone;
`--offline` recomputes and redraws them from it, without Neo4j.

Needs the `analysis` extra (networkx): uv sync --extra analysis.
"""

import json
from collections import Counter, defaultdict
from pathlib import Path

import networkx as nx

from kg.analysis import (
    BLUE_FILL,
    DATA,
    DOCS,
    FIGURES,
    GRID,
    INK,
    INK_2,
    ORANGE,
    ORANGE_FILL,
    SERIES,
    SURFACE,
    figure,
    pyplot,
    save,
)
from kg.etl import LoadError
from kg.ontology import FINDINGS_FILE, named_queries
from kg.report import DASH, table

DOC = DOCS / "graph-ml.md"
JSON_FILE = DATA / "graph-ml.json"
FIGURE = FIGURES / "graph-ml.png"
FINDING = "detected_technique_without_runbook"
# scorer -> networkx link prediction function; AA is the one the page and figure show
SCORERS = {
    "cn": "common neighbours",
    "aa": "Adamic-Adar",
    "ra": "resource allocation",
}
SHOWN = "aa"
BASELINES = {
    "alerts": "baseline: alerts of the technique",
    "rules": "baseline: rules that detect the technique",
}
DIGITS = 4  # of the floats in the JSON file
# My reading of each predicted edge against the runbook's text. Judgement, not output:
# an edge without an entry is shown as not reviewed.
REVIEW = {
    ("runbooks/ssh-bruteforce", "T1021.004"): (
        "debatable",
        "Lateral Movement; 5710 and 5760 are failed logins, which are guessing "
        "rather than use of the service",
    ),
    ("runbooks/ssh-bruteforce", "T1078"): (
        "plausible",
        "the runbook's step 3 and its escalation are about a success after failures",
    ),
    ("runbooks/ssh-bruteforce", "T1021"): (
        "debatable",
        "Lateral Movement, and the parent technique would also claim its other "
        "sub-techniques (RDP, SMB and so on)",
    ),
    ("runbooks/fim-change", "T1565.001"): (
        "plausible",
        "a changed checksum is what the runbook triages",
    ),
    ("runbooks/fim-change", "T1070.004"): (
        "debatable",
        "Wazuh maps every deleted file to both T1070.004 and T1485",
    ),
    ("runbooks/fim-change", "T1485"): (
        "debatable",
        "Wazuh maps every deleted file to both T1070.004 and T1485",
    ),
}

QUERIES = {
    "runbooks": "MATCH (b:Runbook) RETURN b.id AS id, b.title AS title ORDER BY id",
    "covers_rule": """
        MATCH (b:Runbook)-[:COVERS]->(r:Rule)
        RETURN b.id AS a, r.id AS b ORDER BY a, b""",
    "covers_technique": """
        MATCH (b:Runbook)-[:COVERS]->(t:Technique)
        RETURN b.id AS a, t.id AS b ORDER BY a, b""",
    "techniques": """
        MATCH (t:Technique)
        WHERE EXISTS { (:Rule)-[:DETECTS]->(t) } OR EXISTS { (:Runbook)-[:COVERS]->(t) }
        RETURN t.id AS id, t.name AS name,
               COLLECT { MATCH (t)-[:SUBTECHNIQUE_OF]->(p:Technique)
                         RETURN p.id AS id ORDER BY id } AS parents,
               COUNT { (:Technique)-[:SUBTECHNIQUE_OF]->(t) } AS subtechniques,
               COLLECT { MATCH (t)-[:IN_TACTIC]->(x:Tactic)
                         RETURN x.name AS name ORDER BY name } AS tactics,
               COLLECT { MATCH (r:Rule)-[:DETECTS]->(t)
                         RETURN r.id AS id ORDER BY id } AS rules
        ORDER BY id""",
    "child_of": """
        MATCH (c:Rule)-[:CHILD_OF]->(p:Rule)
        RETURN c.id AS a, p.id AS b ORDER BY a, b""",
    "alerts": """
        MATCH (h:Host)<-[:RAISED_ON]-(a:Alert)-[:TRIGGERED_BY]->(r:Rule)
        RETURN h.id AS host, r.id AS rule, count(a) AS alerts ORDER BY host, rule""",
    "hosts": """
        MATCH (h:Host) OPTIONAL MATCH (h)-[:OWNED_BY]->(t:Team)
        RETURN h.id AS id, h.criticality AS criticality, t.id AS team ORDER BY id""",
    "counts": """
        RETURN COUNT { MATCH (:Technique) } AS techniques,
               COUNT { MATCH (:Rule) } AS rules""",
}
RULES_QUERY = """
    MATCH (r:Rule) WHERE r.id IN $ids
    RETURN r.id AS id, r.level AS level, r.description AS description ORDER BY id"""


# --- extract ----------------------------------------------------------------------------


def ancestors(rule: int, parents: dict[int, list[int]]) -> set[int]:
    """Every rule above `rule` on CHILD_OF paths."""
    found: set[int] = set()
    todo = list(parents.get(rule, []))
    while todo:
        parent = todo.pop()
        if parent not in found:
            found.add(parent)
            todo += parents.get(parent, [])
    return found


def extract(graph) -> dict:
    """What the computation needs, read once through ReadOnlyGraph."""
    data = {name: graph.query(query) for name, query in QUERIES.items()}
    for name in ("covers_rule", "covers_technique", "child_of"):
        data[name] = [[row["a"], row["b"]] for row in data[name]]
    data["counts"] = data["counts"][0]
    data["finding"] = graph.query(named_queries(FINDINGS_FILE)[FINDING])

    # CHILD_OF: only the edges of covered rules and above the rules that fired
    parents = _multimap(data["child_of"])
    covered = {rule for _, rule in data["covers_rule"]}
    fired = {row["rule"] for row in data["alerts"]}
    above = set().union(*(ancestors(rule, parents) for rule in fired), set())
    data["child_of"] = [
        [child, parent]
        for child, parent in data["child_of"]
        if child in covered | fired | above or parent in covered
    ]
    data["rules"] = graph.query(RULES_QUERY, {"ids": sorted(fired | covered | above)})
    return data


def _multimap(pairs: list) -> dict:
    out = defaultdict(list)
    for a, b in pairs:
        out[a].append(b)
    return out


# --- link prediction --------------------------------------------------------------------


def coverage_graph(
    data: dict, hide: tuple | None = None, child_of: bool = False
) -> nx.Graph:
    """Undirected COVERS + DETECTS graph without the hidden (runbook, node) edge.

    Nodes are (label, id). child_of adds the rule hierarchy (the mirror task only)."""
    graph = nx.Graph()
    graph.add_nodes_from(("Runbook", b["id"]) for b in data["runbooks"])
    graph.add_nodes_from(("Technique", t["id"]) for t in data["techniques"])
    graph.add_edges_from(
        (("Rule", rule), ("Technique", t["id"]))
        for t in data["techniques"]
        for rule in t["rules"]
    )
    for label, key in (("Rule", "covers_rule"), ("Technique", "covers_technique")):
        graph.add_edges_from(
            (("Runbook", runbook), (label, node)) for runbook, node in data[key]
        )
    if child_of:
        graph.add_edges_from((("Rule", a), ("Rule", b)) for a, b in data["child_of"])
    if hide:
        graph.remove_edge(*hide)
    return graph


def scores(graph: nx.Graph, runbook: str, label: str, scorer: str) -> dict:
    """Non-zero scores of the nodes of `label` that `runbook` has no edge to."""
    source = ("Runbook", runbook)
    pairs = [
        (source, node)
        for node in sorted(n for n in graph if n[0] == label)
        if not graph.has_edge(source, node)
    ]
    if scorer == "cn":
        scored = ((u, v, len(set(nx.common_neighbors(graph, u, v)))) for u, v in pairs)
    elif scorer == "aa":
        scored = nx.adamic_adar_index(graph, pairs)
    else:
        scored = nx.resource_allocation_index(graph, pairs)
    return {v[1]: score for _, v, score in scored if score > 0}


def rank(scored: dict, target, candidates: int) -> float:
    """Rank of `target` among `candidates`; tied candidates share their mean rank.

    `scored` holds the non-zero scores, every other candidate scores 0."""
    score = scored.get(target, 0)
    values = [round(v, 9) for v in scored.values() if v > 0]
    score = round(score, 9)
    better = sum(v > score for v in values)
    tied = sum(v == score for v in values) if score else candidates - len(values)
    return better + (tied + 1) / 2


def metrics(ranks: list[float]) -> dict:
    return {
        "hits1": sum(r <= 1 for r in ranks),
        "hits3": sum(r <= 3 for r in ranks),
        "mrr": round(sum(1 / r for r in ranks) / len(ranks), DIGITS) if ranks else 0,
    }


def leave_one_out(
    data: dict,
    label: str,
    scorers: list[str],
    child_of: bool = False,
    baselines: dict[str, dict] | None = None,
) -> dict:
    """Hide each declared Runbook-COVERS->label edge and rank it among the nodes the
    runbook does not cover."""
    edges = data["covers_technique" if label == "Technique" else "covers_rule"]
    total = data["counts"]["techniques" if label == "Technique" else "rules"]
    rows = []
    for runbook, target in edges:
        others = sum(r == runbook and t != target for r, t in edges)
        hidden = (("Runbook", runbook), (label, target))
        graph = coverage_graph(data, hide=hidden, child_of=child_of)
        row = {
            "runbook": runbook,
            "target": target,
            "candidates": total - others,
            "ranks": {},
            "top": {},
        }
        for scorer in scorers:
            scored = scores(graph, runbook, label, scorer)
            row["ranks"][scorer] = rank(scored, target, total - others)
            row["top"][scorer] = sorted(scored, key=lambda n: (-scored[n], n))[:3]
        known = {t for r, t in edges if r == runbook and t != target}
        for name, popularity in (baselines or {}).items():
            scored = {t: n for t, n in popularity.items() if n and t not in known}
            row["ranks"][name] = rank(scored, target, total - others)
        rows.append(row)
    names = [*scorers, *(baselines or {})]
    result = {
        "n": len(rows),
        "rows": rows,
        "metrics": {name: metrics([r["ranks"][name] for r in rows]) for name in names},
    }
    if rows:  # a uniformly random ranking, in expectation
        sizes = [r["candidates"] for r in rows]
        result["metrics"]["random"] = {
            "hits1": round(sum(1 / n for n in sizes), DIGITS),
            "hits3": round(sum(min(3, n) / n for n in sizes), DIGITS),
            "mrr": round(
                sum(sum(1 / k for k in range(1, n + 1)) / n for n in sizes)
                / len(sizes),
                DIGITS,
            ),
        }
    return result


# --- results ----------------------------------------------------------------------------


def compute(data: dict) -> dict:
    """Every number of docs/graph-ml.md and the figure."""
    view = _View(data)
    gap = view.gap()
    reported = [(r["technique"], r["alerts"]) for r in data["finding"]]
    if sorted(reported) != sorted((g["technique"], g["alerts"]) for g in gap):
        raise LoadError(f"the gap computed here differs from the finding {FINDING}")
    popularity = {
        "alerts": {t["id"]: view.technique_alerts(t["id"]) for t in data["techniques"]},
        "rules": {t["id"]: len(t["rules"]) for t in data["techniques"]},
    }
    mirror = leave_one_out(data, "Rule", [SHOWN], child_of=True)
    return {
        "loo": leave_one_out(
            data, "Technique", list(SCORERS), baselines=popularity
        ),
        "mirror": {
            "n": mirror["n"],
            **mirror["metrics"][SHOWN],
        },
        "predicted": view.predicted(),
        "gap": gap,
        "rules_only_via_technique": view.rules_only_via_technique(),
        "techniques_without_rule": view.techniques_without_rule(),
        "new_runbooks": view.new_runbooks(gap),
        "pagerank": pagerank(data, view, [g["technique"] for g in gap
                                          if g["status"] == "uncovered"]),
    }  # fmt: skip


class _View:
    """Lookups over the extract."""

    def __init__(self, data: dict) -> None:
        self.data = data
        self.rules = {r["id"]: r for r in data["rules"]}
        self.techniques = {t["id"]: t for t in data["techniques"]}
        self.alerts: Counter = Counter()  # rule -> alerts; an alert has one rule
        self.hosts = defaultdict(set)  # rule -> hosts
        for row in data["alerts"]:
            self.alerts[row["rule"]] += row["alerts"]
            self.hosts[row["rule"]].add(row["host"])
        self.by_rule = defaultdict(list)  # rule -> runbooks
        for runbook, rule in data["covers_rule"]:
            self.by_rule[rule].append(runbook)
        self.by_technique = defaultdict(list)  # technique -> runbooks, declared
        for runbook, technique in data["covers_technique"]:
            self.by_technique[technique].append(runbook)
        self.parents = _multimap(data["child_of"])

    def fired(self, technique: str) -> list[int]:
        return [r for r in self.techniques[technique]["rules"] if self.alerts[r]]

    def technique_alerts(self, technique: str) -> int:
        return sum(self.alerts[r] for r in self.fired(technique))

    def technique_hosts(self, rules: list[int]) -> list[str]:
        return sorted(set().union(*(self.hosts[r] for r in rules), set()))

    def covering(self, technique: str) -> list[str]:
        """Runbooks of the technique or, inherited, of its parent technique."""
        ids = [technique, *self.techniques[technique]["parents"]]
        return sorted({b for i in ids for b in self.by_technique.get(i, [])})

    def predicted(self) -> list[dict]:
        """Pairs that share a rule, unless the runbook covers the technique already."""
        graph = coverage_graph(self.data)
        out = []
        for runbook in (b["id"] for b in self.data["runbooks"]):
            by_scorer = {s: scores(graph, runbook, "Technique", s) for s in SCORERS}
            declared = {t for r, t in self.data["covers_technique"] if r == runbook}
            tactics = {x for t in declared for x in self.techniques[t]["tactics"]}
            for tid in by_scorer["cn"]:
                if runbook in self.covering(tid):
                    continue
                technique = self.techniques[tid]
                shared = [r for r in technique["rules"] if runbook in self.by_rule[r]]
                verdict, note = REVIEW.get((runbook, tid), ("not reviewed", DASH))
                out.append(
                    {
                        "runbook": runbook,
                        "technique": tid,
                        "name": technique["name"],
                        "tactics": technique["tactics"],
                        "same_tactic": bool(tactics & set(technique["tactics"])),
                        "subtechniques": technique["subtechniques"],
                        "rules": shared,
                        "alerts": sum(self.alerts[r] for r in shared),
                        "technique_alerts": self.technique_alerts(tid),
                        "scores": {
                            s: round(by_scorer[s][tid], DIGITS) for s in SCORERS
                        },
                        "verdict": verdict,
                        "note": note,
                    }
                )
        key = lambda e: (-e["scores"][SHOWN], -e["alerts"], e["technique"])  # noqa: E731
        return sorted(out, key=key)

    def gap(self) -> list[dict]:
        """The finding's techniques and how far rule-level coverage reaches them."""
        out = []
        for tid in self.techniques:
            fired = self.fired(tid)
            if not fired or self.covering(tid):
                continue
            covered = [r for r in fired if self.by_rule[r]]
            out.append(
                {
                    "technique": tid,
                    "name": self.techniques[tid]["name"],
                    "alerts": self.technique_alerts(tid),
                    "covered_alerts": sum(self.alerts[r] for r in covered),
                    "rules": fired,
                    "covered_rules": covered,
                    "runbooks": sorted({b for r in covered for b in self.by_rule[r]}),
                    "hosts": self.technique_hosts(fired),
                    "status": "uncovered"
                    if not covered
                    else "metadata"
                    if len(covered) == len(fired)
                    else "partly",
                }
            )
        return sorted(out, key=lambda g: (-g["alerts"], g["technique"]))

    def rules_only_via_technique(self) -> list[dict]:
        """Fired rules no runbook lists, although a runbook covers their technique."""
        top = max((self.rules[r]["level"] for r in self.alerts), default=0)
        out = []
        for rule in sorted(self.alerts):
            if self.by_rule[rule]:
                continue
            via = {
                t["id"]: self.covering(t["id"])
                for t in self.data["techniques"]
                if rule in t["rules"] and self.covering(t["id"])
            }
            if via:
                level = self.rules[rule]["level"]
                peers = [r for r in self.alerts if self.rules[r]["level"] == level]
                out.append(
                    {
                        "rule": rule,
                        "level": level,
                        "description": self.rules[rule]["description"],
                        "alerts": self.alerts[rule],
                        "hosts": sorted(self.hosts[rule]),
                        "via": via,
                        "only_rule_at_top_level": level == top and peers == [rule],
                    }
                )
        return out

    def techniques_without_rule(self) -> list[dict]:
        """Declared Runbook-COVERS->Technique edges to a technique no rule detects."""
        return [
            {
                "runbook": runbook,
                "technique": tid,
                "name": self.techniques[tid]["name"],
                "runbook_rules": [r for b, r in self.data["covers_rule"] if b == runbook],
            }
            for runbook, tid in self.data["covers_technique"]
            if not self.techniques[tid]["rules"]
        ]  # fmt: skip

    def new_runbooks(self, gap: list[dict]) -> list[dict]:
        """Uncovered techniques grouped by a shared ancestor of their rules, the group
        with the most alerts first (then the highest level)."""
        groups: list[dict] = []
        for item in (g for g in gap if g["status"] == "uncovered"):
            family = set(item["rules"]).union(
                *(ancestors(r, self.parents) for r in item["rules"])
            )
            joined = [g for g in groups if g["family"] & family]
            merged = {
                "techniques": [item["technique"]],
                "rules": set(item["rules"]),
                "family": family,
                "shared": None,
            }
            for group in joined:
                shared = merged["family"] & group["family"]
                merged["shared"] = min(shared, key=lambda r: (r not in self.rules, r))
                merged["techniques"] += group["techniques"]
                merged["rules"] |= group["rules"]
                merged["family"] |= group["family"]
                groups.remove(group)
            groups.append(merged)
        out = []
        for group in groups:
            rules = sorted(group["rules"])
            shared = group["shared"]
            # other fired rules under the same ancestor that no runbook lists
            related = [
                r
                for r in sorted(self.alerts)
                if shared is not None
                and r not in rules
                and not self.by_rule[r]
                and shared in {r} | ancestors(r, self.parents)
            ]
            hosts = self.technique_hosts(rules)
            out.append(
                {
                    "techniques": sorted(group["techniques"]),
                    "rules": rules,
                    "alerts": sum(self.alerts[r] for r in rules),
                    "max_level": max(self.rules[r]["level"] for r in rules),
                    "shared_parent": shared,
                    "related_rules": related,
                    "related_alerts": sum(self.alerts[r] for r in related),
                    "hosts": hosts,
                    "teams": sorted(
                        {h["team"] for h in self.data["hosts"] if h["id"] in hosts}
                    ),
                }
            )
        return sorted(
            out, key=lambda g: (-g["alerts"], -g["max_level"], g["techniques"])
        )


# --- PageRank ---------------------------------------------------------------------------


def lab_graph(data: dict, weighted: bool) -> nx.Graph:
    """Hosts, teams, fired rules, their techniques and tactics, runbooks. Alerts are
    the weight of the Host-Rule edges; every other edge weighs 1."""
    graph = nx.Graph()
    fired = {row["rule"] for row in data["alerts"]}
    for row in data["alerts"]:
        graph.add_edge(("Host", row["host"]), ("Rule", row["rule"]),
                       weight=row["alerts"] if weighted else 1)  # fmt: skip
    for host in data["hosts"]:
        if host["team"]:
            graph.add_edge(("Host", host["id"]), ("Team", host["team"]), weight=1)
    for t in data["techniques"]:
        rules = [r for r in t["rules"] if r in fired]
        for rule in rules:
            graph.add_edge(("Rule", rule), ("Technique", t["id"]), weight=1)
        for tactic in t["tactics"] if rules else []:
            graph.add_edge(("Technique", t["id"]), ("Tactic", tactic), weight=1)
    for label, key in (("Rule", "covers_rule"), ("Technique", "covers_technique")):
        for runbook, node in data[key]:
            if (label, node) in graph:
                graph.add_edge(("Runbook", runbook), (label, node), weight=1)
    return graph


def spearman(a: list[float], b: list[float]) -> float:
    """Spearman's rank correlation, mean ranks for ties."""

    def ranks(values: list[float]) -> list[float]:
        return [
            sum(v < x for v in values) + (sum(v == x for v in values) + 1) / 2
            for x in values
        ]

    ra, rb = ranks(a), ranks(b)
    ma, mb = sum(ra) / len(ra), sum(rb) / len(rb)
    cov = sum((x - ma) * (y - mb) for x, y in zip(ra, rb, strict=True))
    var = sum((x - ma) ** 2 for x in ra) * sum((y - mb) ** 2 for y in rb)
    return round(cov / var**0.5, DIGITS) if var else 0.0


def pagerank(data: dict, view: _View, uncovered: list[str]) -> dict:
    """PageRank of the detected techniques vs their alert count and their degree."""
    detected = sorted(t for t in view.techniques if view.fired(t))
    alerts = {t: view.technique_alerts(t) for t in detected}
    out = {
        "techniques": len(detected),
        "uncovered_by_alerts": sorted(uncovered, key=lambda t: (-alerts[t], t)),
    }
    for name, weighted in (("weighted", True), ("unweighted", False)):
        graph = lab_graph(data, weighted)
        value = nx.pagerank(graph, weight="weight")
        pr = {t: value[("Technique", t)] for t in detected}
        degree = {t: graph.degree(("Technique", t)) for t in detected}
        order = sorted(detected, key=lambda t: (-round(pr[t], 9), t))
        out[name] = {
            "nodes": graph.number_of_nodes(),
            "edges": graph.number_of_edges(),
            "spearman_alerts": spearman([pr[t] for t in detected],
                                        [alerts[t] for t in detected]),
            "spearman_degree": spearman([pr[t] for t in detected],
                                        [degree[t] for t in detected]),
            "top": order[:3],
            "uncovered": [t for t in order if t in uncovered],
        }  # fmt: skip
    return out


# --- the JSON file ----------------------------------------------------------------------


def dumps(doc: dict) -> str:
    """JSON with one list item per line, so the committed file diffs well."""

    def block(value, depth: int) -> str:
        pad = "  " * depth
        if isinstance(value, dict) and value and depth < 2:
            items = [
                f"{pad}  {json.dumps(k)}: {block(v, depth + 1)}"
                for k, v in value.items()
            ]
            return "{\n" + ",\n".join(items) + f"\n{pad}}}"
        if isinstance(value, list) and value and depth <= 2:
            items = [f"{pad}  {json.dumps(v, ensure_ascii=False)}" for v in value]
            return "[\n" + ",\n".join(items) + f"\n{pad}]"
        return json.dumps(value, ensure_ascii=False)

    return block(doc, 0) + "\n"


# --- the page ---------------------------------------------------------------------------


def _short(runbook: str) -> str:
    return runbook.split("/")[-1]


def _ids(values: list) -> str:
    """ "a", "a and b", "a, b and c"."""
    items = [str(v) for v in values]
    if len(items) < 2:
        return "".join(items)
    return ", ".join(items[:-1]) + " and " + items[-1]


def _words(n: int) -> str:
    names = "no one two three four five six seven eight nine ten".split()
    return names[n] if n < len(names) else str(n)


def render(doc: dict) -> str:
    data, res = doc["graph"], doc["results"]
    loo, gap, predicted = res["loo"], res["gap"], res["predicted"]
    by_status = defaultdict(list)
    for item in gap:
        by_status[item["status"]].append(item)
    uncovered = by_status["uncovered"]
    closed = {e["technique"] for e in predicted}
    left = [g["technique"] for g in gap if g["technique"] not in closed]
    partly = by_status["partly"]
    partly = (
        f" ({_ids([g['technique'] for g in partly])} only partly)" if partly else ""
    )
    lines = [
        "# Graph ML: where runbook coverage is missing",
        "",
        "<!-- Generated by `uv run kg analysis graph-ml` (kg/kg/analysis/graph_ml.py) "
        "from docs/data/graph-ml.json; do not edit by hand. -->",
        "",
        f"`kg findings` lists {_words(len(gap))} techniques that were detected in the "
        "lab and have no runbook. Looking at the graph around them splits that list in "
        f"two: {_words(len(gap) - len(uncovered))} are detected by rules that a runbook "
        f"already covers{partly}, and {_words(len(uncovered))} "
        f"({_ids([g['technique'] for g in uncovered])}) have no runbook at any level. "
        "The first group needs someone to check the runbooks' metadata; only the "
        "second needs new runbooks.",
        "",
        "![Declared, predicted and missing runbook coverage](figures/graph-ml.png)",
        "",
        "## Question",
        "",
        "A runbook declares coverage twice in its front matter: the Wazuh rules it "
        "handles (`Runbook COVERS Rule`, "
        f"{len(data['covers_rule'])} edges) and the ATT&CK techniques it is about "
        f"(`Runbook COVERS Technique`, {len(data['covers_technique'])} edges, inherited "
        "by sub-techniques). Rules detect techniques (`Rule DETECTS Technique`), so the "
        "two declarations can be compared. The finding "
        f"`{FINDING}` uses only the second one. Which `Runbook COVERS Technique` edges "
        "does the rest of the graph suggest are missing?",
        "",
        "## Method",
        "",
        "This is link prediction. The graph is undirected and has the `COVERS` and "
        f"`DETECTS` edges of all {data['counts']['rules']} rules. A runbook and a "
        "technique are scored by the rules they share:",
        "",
        "- common neighbours: the number of shared rules;",
        "- Adamic-Adar: each shared rule counts 1 / log(degree), so a rule that "
        "detects several techniques is weaker evidence for each;",
        "- resource allocation: the same with 1 / degree.",
        "",
        "The scores are networkx's "
        "([common_neighbors](https://networkx.org/documentation/stable/reference/generated/networkx.classes.function.common_neighbors.html), "
        "[link prediction](https://networkx.org/documentation/stable/reference/algorithms/link_prediction.html)). "
        "There is no training and no random seed. Alert counts are shown as evidence "
        "and are not part of the score.",
        "",
        "## Evaluation",
        "",
        f"Leave-one-out: hide one of the {loo['n']} declared technique edges, score "
        f"the runbook against all {data['counts']['techniques']} techniques, and note "
        "the rank of the hidden one. Tied techniques share their mean rank.",
        "",
    ]
    rows = []
    for name, label in [
        *SCORERS.items(), *BASELINES.items(), ("random", "baseline: random order")
    ]:  # fmt: skip
        m = loo["metrics"][name]
        hits = [
            f"{m[k]}/{loo['n']}" if name != "random" else f"{m[k]:.2f}/{loo['n']}"
            for k in ("hits1", "hits3")
        ]
        rows.append([label, *hits, f"{m['mrr']:.3f}"])
    lines += table(["score", "Hits@1", "Hits@3", "MRR"], rows, "lrrr")
    lines += ["", "The random row is the expected value.", ""]
    lines += table(
        ["hidden edge", "rank", "top 3 by Adamic-Adar"],
        [
            [
                f"{_short(r['runbook'])} COVERS {r['target']}",
                f"{r['ranks'][SHOWN]:g}",
                ", ".join(r["top"][SHOWN]) or DASH,
            ]
            for r in loo["rows"]
        ],
        "lrl",
    )
    without = res["techniques_without_rule"]
    lines += [
        "",
        f"**n = {loo['n']}.** One edge moves Hits@1 by {100 / loo['n']:.0f} points, so "
        "these numbers are a sanity check and not an estimate of quality. They "
        "mostly measure how well a runbook's rule list agrees with its technique list: "
        "a hidden edge is found when the runbook also lists the rules that detect the "
        "technique.",
    ]
    if without:
        lines[-1] += (
            f" The miss is {_short(without[0]['runbook'])} COVERS "
            f"{without[0]['technique']}: no rule detects that technique, so no score "
            "built on shared rules can find it."
        )
    mirror = res["mirror"]
    lines += [
        "",
        f"The mirror task, hiding the {mirror['n']} `Runbook COVERS Rule` edges and "
        f"adding the rule hierarchy, is weak (MRR {mirror['mrr']:.2f}, Hits@1 "
        f"{mirror['hits1']}/{mirror['n']}) and is not used.",
        "",
        "## Candidate edges",
        "",
        f"Every pair with a score above zero that is not covered yet: "
        f"{len(predicted)} edges. **They are candidates for a person to confirm, not "
        "missing facts.** The rule-to-technique mappings are Wazuh's, and sharing a rule "
        "does not mean the runbook tells an analyst what to do about the technique. The "
        "last two columns are our reading of each edge against the runbook's text.",
        "",
    ]
    lines += table(
        ["runbook", "technique", "tactics", "AA", "CN", "RA", "shared rules",
         "alerts", "reading", "why"],
        [
            [
                _short(e["runbook"]), f"{e['technique']} {e['name']}",
                ", ".join(e["tactics"]), f"{e['scores']['aa']:.2f}",
                str(e["scores"]["cn"]), f"{e['scores']['ra']:.2f}",
                ", ".join(map(str, e["rules"])),
                str(e["alerts"]) if e["alerts"] == e["technique_alerts"]
                else f"{e['alerts']} of {e['technique_alerts']}",
                e["verdict"], e["note"],
            ]
            for e in predicted
        ],
        "lllrrrlrll",
    )  # fmt: skip
    if predicted and not any(e["same_tactic"] for e in predicted):
        lines += [
            "",
            "None of the candidates shares a tactic with the technique its runbook "
            "declares. That is a reason to review them one by one.",
        ]
    plausible = [e["technique"] for e in predicted if e["verdict"] == "plausible"]
    lines += [
        "",
        f"If all were accepted, the finding would shrink from {len(gap)} techniques to "
        f"{len(left)} ({_ids(left)}). If only the plausible ones were "
        f"({_ids(plausible)}), {len(gap) - len(set(plausible))} would stay.",
        "",
        "## What the graph shows",
        "",
        "The alerts say which techniques are frequent. The flat finding says which have "
        "no technique-level runbook. Neither says why. Following Alert, Rule, Technique "
        "and Runbook together does:",
        "",
    ]
    lines += table(
        ["technique", "alerts", "alerts whose rule has a runbook", "rules", "hosts",
         "kind of gap"],
        [
            [
                f"{g['technique']} {g['name']}", str(g["alerts"]),
                str(g["covered_alerts"]), ", ".join(map(str, g["rules"])),
                ", ".join(g["hosts"]), _KIND[g["status"]],
            ]
            for g in gap
        ],
        "lrrlll",
    )  # fmt: skip
    lines += ["", *_insights(res, view=_View(data), by_status=by_status)]
    lines += ["", "## PageRank: nothing beyond alert counts", "", _pagerank_text(res)]
    lines += ["", "## Limitations", "", *_limitations(res, data)]
    lines += [
        "",
        "## Future work",
        "",
        "- Have the runbooks' author accept or reject the candidates, and use the "
        "decisions as the first real labels.",
        "- Check the two declarations against each other whenever a runbook changes: a "
        "`kg findings` query for rules covered only through a technique, and one for "
        "declared techniques that no rule detects.",
        "- With tens of runbooks, repeat the evaluation and compare with node "
        "embeddings. On this graph they would have four positive examples to learn "
        "from."
        if loo["n"] == 4
        else "- With tens of runbooks, repeat the evaluation and compare with node "
        "embeddings.",
        "",
        "## Reproduce",
        "",
        "```bash",
        "cd kg && uv sync --extra analysis",
        "uv run kg analysis graph-ml             # reads Neo4j (read-only), writes all three files",
        "uv run kg analysis graph-ml --offline   # from docs/data/graph-ml.json, no Neo4j",
        "```",
    ]
    return "\n".join(lines) + "\n"


_KIND = {
    "metadata": "the two declarations disagree",
    "partly": "partly: one rule has no runbook",
    "uncovered": "**no runbook at any level**",
}


def _insights(res: dict, view: _View, by_status: dict) -> list[str]:
    lines = []
    metadata, partly = by_status["metadata"], by_status["partly"]
    n = 1
    if metadata:
        text = (
            f"{n}. **Part of the gap is metadata.** Every alert of "
            f"{_ids([g['technique'] for g in metadata])} comes from a rule that a "
            "runbook lists, so an analyst who opens one of these alerts already has a "
            "runbook. The technique-level declaration just does not say so, or the rule "
            "maps to a technique the runbook is not about."
        )
        for g in partly:
            missing = [r for r in g["rules"] if r not in g["covered_rules"]]
            text += (
                f" {g['technique']} is in between: {g['covered_alerts']} of "
                f"{g['alerts']} alerts, the rest come from rule {_ids(missing)}."
            )
        lines.append(text)
        n += 1
    for item in res["rules_only_via_technique"]:
        via = _ids([f"{t} ({_ids([_short(b) for b in bs])})"
                    for t, bs in item["via"].items()])  # fmt: skip
        top = (
            f"It is the only rule of level {item['level']}, the highest in the data. "
            if item["only_rule_at_top_level"]
            else ""
        )
        lines.append(
            f"{n}. **Rule {item['rule']} is missing from a rule list.** "
            f'"{item["description"].rstrip(".")}" fired {item["alerts"]} times on '
            f"{_ids(item['hosts'])}. {top}A runbook reaches it only through {via}, not "
            "at rule level."
            + (
                " The runbook's text does describe this case (a login success after a "
                "burst of failures, escalate at once), so adding the rule to its list "
                "looks like the cheapest fix here."
                if item["rule"] == 40112
                else ""
            )
        )
        n += 1
    for item in res["techniques_without_rule"]:
        lines.append(
            f"{n}. **{_short(item['runbook'])} declares a technique nothing detects.** "
            f"It covers {item['technique']} {item['name']}, but none of the "
            f"{view.data['counts']['rules']} rules detects that technique. Its own rules "
            f"({_ids(item['runbook_rules'])}) map to other techniques or to none. A "
            "search by technique can never lead from an alert to this declaration."
        )
        n += 1
    groups = res["new_runbooks"]
    if groups:
        lines.append(f"{n}. **Which runbook to write first.** " + _first(groups, view))
    return lines


def _first(groups: list[dict], view: _View) -> str:
    first, rest = groups[0], groups[1:]

    def describe(rule: int) -> str:
        info = view.rules[rule]
        return f'{rule} "{info["description"].rstrip(".")}" (level {info["level"]})'

    text = f"{_ids(first['techniques'])}: rules {_ids([describe(r) for r in first['rules']])}. "
    if first["shared_parent"] is not None:
        parent = view.rules[first["shared_parent"]]
        text += (
            f"In the rule hierarchy they share an ancestor, rule {parent['id']} "
            f'"{parent["description"].rstrip(".")}", so one runbook can serve both. '
        )
    text += (
        f"They account for {first['alerts']} of the "
        f"{sum(g['alerts'] for g in groups)} alerts of these techniques, all on "
        f"{_ids(first['hosts'])} ({_ids(first['teams'])})"
    )
    if first["related_rules"]:
        text += (
            f"; the same runbook would also serve rule {_ids(first['related_rules'])}, "
            f"which fired {first['related_alerts']} times and maps to no technique"
        )
    text += ". "
    for group in rest:
        text += (
            f"Next is {_ids(group['techniques'])} (rules {_ids(group['rules'])}, "
            f"{group['alerts']} alerts, highest level {group['max_level']}). "
        )
    return text + (
        "The order follows alert count and rule level. Someone who weighs attack stage "
        "more could put account creation first, because it happens after a break-in."
    )


def _pagerank_text(res: dict) -> str:
    pr = res["pagerank"]
    w, u = pr["weighted"], pr["unweighted"]
    return (
        f"Weighted PageRank on the lab subgraph ({w['nodes']} nodes, {w['edges']} edges; "
        "alerts as weights of the Host-Rule edges) does not help to rank the "
        f"{pr['techniques']} detected techniques. Its Spearman correlation with the "
        f"alert count is {w['spearman_alerts']:.2f}, and {u['spearman_alerts']:.2f} "
        "without weights. With the technique's own number of edges it is "
        f"{w['spearman_degree']:.2f} weighted and {u['spearman_degree']:.2f} "
        "unweighted: without weights the score mostly repeats how many rules, tactics "
        "and runbooks a technique is linked to; with them, a rule with many alerts "
        "passes most of its score back to its hosts. The order of the "
        f"uncovered techniques is {', '.join(w['uncovered'])} with weights and "
        f"{', '.join(u['uncovered'])} without, against "
        f"{', '.join(pr['uncovered_by_alerts'])} by alerts. A ranking that changes with "
        "a modelling choice is no basis for a priority, so PageRank is not used above "
        "and has no figure."
    )


def _limitations(res: dict, data: dict) -> list[str]:
    covering = {r for r, _ in data["covers_technique"]}
    return [
        f"- **Very little data.** {len(data['runbooks'])} runbooks, "
        f"{len(covering)} of them with a declared technique, "
        f"{res['loo']['n']} edges to evaluate on. No confidence interval would be "
        "meaningful.",
        "- **The method only sees shared rules.** It cannot suggest a runbook for a "
        "technique whose rules no runbook lists, and it cannot say that a candidate is "
        "wrong.",
        "- **Wazuh's mappings are taken as given**, and some are loose: rule 31516 "
        '"Suspicious URL access" maps to T1055 Process Injection. The alerts behind '
        "T1055 are web requests, so the case for a web runbook rests on the rules and "
        "not on that technique.",
        "- **Scripted lab.** Alert counts reflect how often a script ran "
        "([dataset.md](dataset.md#known-limitations)).",
        "- **The readings are one person's judgement**, not a review by the runbooks' "
        "owners.",
    ]


# --- the figure -------------------------------------------------------------------------


def draw(doc: dict, path: Path) -> Path:
    """Runbooks left, techniques right; declared edges solid, candidates dashed."""
    from matplotlib.lines import Line2D
    from matplotlib.patches import FancyBboxPatch, Patch

    data, res = doc["graph"], doc["results"]
    view = _View(data)
    plt = pyplot()
    fig = figure(plt)
    ax = fig.add_axes((0, 0, 1, 1))
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")

    declared = [(b, t) for b, t in data["covers_technique"]]
    edges = {(e["runbook"], e["technique"]): e for e in res["predicted"]}
    uncovered = [g for g in res["gap"] if g["status"] == "uncovered"]
    size: Counter = Counter(b for b, _ in [*declared, *edges])
    runbooks = sorted((b["id"] for b in data["runbooks"]), key=lambda b: (-size[b], b))
    rows = []  # (technique, runbook or None), top to bottom
    for runbook in runbooks:
        rows += [(t, runbook) for b, t in declared if b == runbook]
        rows += [(t, runbook) for b, t in edges if b == runbook]

    top, bottom, gap_y = 0.815, 0.115, 0.028
    step = (top - bottom - gap_y) / (len(rows) + len(uncovered) - 1)
    ys = {row: top - i * step for i, row in enumerate(rows)}
    left, right, x_tech, x_end = 0.02, 0.215, 0.6, 0.98
    height = step * 0.76

    def box(x0: float, x1: float, y: float, fill: str, edge: str, **kw) -> None:
        ax.add_patch(
            FancyBboxPatch(
                (x0, y - height / 2), x1 - x0, height, facecolor=fill, edgecolor=edge,
                boxstyle="round,pad=0,rounding_size=0.006", linewidth=2, zorder=3, **kw,
            )
        )  # fmt: skip

    isolated = [b for b in runbooks if not size[b]]
    for runbook in runbooks:
        mine = [ys[row] for row in rows if row[1] == runbook]
        if mine:
            y = sum(mine) / len(mine)
            box(left, right, y, BLUE_FILL, SERIES)
        else:
            y = top - (len(rows) + isolated.index(runbook)) * step - gap_y
            box(left, right, y, SURFACE, GRID)
        ax.text((left + right) / 2, y, _short(runbook), ha="center", va="center",
                fontsize=13 if len(_short(runbook)) < 20 else 12, zorder=4,
                color=INK if mine else INK_2)  # fmt: skip
        if not mine:
            ax.text(right + 0.012, y, "declares no rule or technique", va="center",
                    fontsize=12, color=INK_2)  # fmt: skip
        for technique, _ in [row for row in rows if row[1] == runbook]:
            edge = edges.get((runbook, technique))
            end = ys[(technique, runbook)]
            ax.plot([right, x_tech], [y, end], color=SERIES, lw=2.6,
                    ls=(0, (4, 2.4)) if edge else "-", zorder=1)  # fmt: skip
            if edge:
                share = 0.7
                ax.text(
                    right + share * (x_tech - right), y + share * (end - y),
                    f"{edge['scores'][SHOWN]:.2f}  via {', '.join(map(str, edge['rules']))}",
                    ha="center", va="center", fontsize=12, zorder=2,
                    bbox={"facecolor": SURFACE, "edgecolor": "none", "pad": 1.5},
                )  # fmt: skip

    def technique_box(tid: str, y: float, fill: str, edge: str, note: str) -> None:
        box(x_tech, x_end, y, fill, edge)
        ax.text(x_tech + 0.01, y, f"{tid}  {view.techniques[tid]['name']}",
                va="center", fontsize=13, zorder=4)  # fmt: skip
        ax.text(x_end - 0.01, y, note, va="center", ha="right", fontsize=12,
                color=INK_2, zorder=4)  # fmt: skip

    undetected = {t["technique"] for t in res["techniques_without_rule"]}
    for technique, runbook in rows:
        known = (runbook, technique) not in edges
        note = (
            "no rule detects it"
            if technique in undetected
            else f"{view.technique_alerts(technique)} alerts"
        )
        technique_box(technique, ys[(technique, runbook)],
                      BLUE_FILL if known else SURFACE, SERIES, note)  # fmt: skip
    for i, item in enumerate(uncovered):
        y = top - (len(rows) + i) * step - gap_y
        technique_box(item["technique"], y, ORANGE_FILL, ORANGE,
                      f"{item['alerts']} alerts")  # fmt: skip

    fig.text(
        0.02, 0.953,
        f"{len(res['gap'])} detected techniques lack a runbook: "
        f"{len(res['gap']) - len(uncovered)} have a candidate, {len(uncovered)} have none",
        fontsize=22, va="center",
    )  # fmt: skip
    fig.legend(
        handles=[
            Line2D([], [], color=SERIES, lw=2.6, label="declared COVERS"),
            Line2D([], [], color=SERIES, lw=2.6, ls=(0, (4, 2.4)),
                   label="candidate: Adamic-Adar score, shared rules"),
            Patch(facecolor=ORANGE_FILL, edgecolor=ORANGE, lw=2,
                  label="no runbook at any level"),
        ],
        loc="center left", bbox_to_anchor=(0.012, 0.89), ncol=3, frameon=False,
        fontsize=14, handlelength=2.2, columnspacing=1.8,
    )  # fmt: skip
    loo = res["loo"]
    shown, base = loo["metrics"][SHOWN], loo["metrics"]["alerts"]
    fig.text(
        0.02, 0.04,
        f"Leave-one-out, n = {loo['n']}: {shown['hits1']} ranked first, MRR "
        f"{shown['mrr']:.2f} (by alert count {base['mrr']:.2f}). Candidates need a "
        "person's review.",
        fontsize=14, color=INK_2, va="center",
    )  # fmt: skip
    path.parent.mkdir(parents=True, exist_ok=True)
    return save(plt, fig, path)


# --- run --------------------------------------------------------------------------------


def run(
    graph=None,
    json_file: Path = JSON_FILE,
    doc_file: Path = DOC,
    figure_file: Path = FIGURE,
) -> tuple[dict, list[Path]]:
    """The JSON file, the page and the figure; without a graph, from the JSON file."""
    if graph is not None:
        data = extract(graph)
    elif json_file.is_file():
        data = json.loads(json_file.read_text(encoding="utf-8"))["graph"]
    else:
        raise LoadError(f"no {json_file}; run `uv run kg analysis graph-ml` first")
    doc = {"graph": data, "results": compute(data)}
    json_file.parent.mkdir(parents=True, exist_ok=True)
    json_file.write_text(dumps(doc), encoding="utf-8")
    doc_file.write_text(render(doc), encoding="utf-8")
    return doc, [json_file, doc_file, draw(doc, figure_file)]
