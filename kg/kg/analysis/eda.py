"""The dataset: sources, cleaning, size statistics, EDA figures (docs/dataset.md).

`uv run kg analysis eda` works offline. It parses every source with the loaders' own
pure functions, so the counts are those of the data `kg load all --offline` writes:
the pinned ATT&CK bundle (kg/data/raw, SHA-256 in kg/data/sources.lock; downloaded
once if it is missing), the committed rules and runtime snapshots, the runbooks in
knowledge/ and the card corpus. It writes docs/dataset.md and the slide figures
docs/figures/eda.png (2 x 2) and eda-hosts / eda-days / eda-levels / eda-rules.png.

The alert categories of the figures are by decoder: configuration checks (sca,
rootcheck), SSH authentication (sshd) and everything else.
"""

import json
from collections import Counter, defaultdict
from pathlib import Path

from wazuh_mcp.knowledge import bundle_root, load_bundle

from kg import corpus
from kg.analysis import (
    DOCS,
    FIGURES,
    INK_2,
    MIN_PT,
    MUTED,
    ORANGE,
    ROOT,
    SERIES,
    SURFACE,
    figure,
    pyplot,
    save,
)
from kg.etl import GraphData, attack, rules, runbooks, runtime, sources
from kg.report import DASH, table

DOC = DOCS / "dataset.md"
SCENARIOS = ROOT / "lab" / "scenarios" / "spec.json"  # read only
HIGH = 10  # rule level from which an alert is in the high band
BAND = "#efeeea"  # background of the high band: neutral, not a category colour
TOP_RULES = 10
PANELS = ("eda-hosts", "eda-days", "eda-levels", "eda-rules")
# decoder -> category of the figures (anything else: "other")
CATEGORY_OF = {"sca": "config", "rootcheck": "config", "sshd": "ssh"}
CATEGORIES = {  # in stacking order: name, colour
    "config": ("Config checks (SCA, rootcheck)", MUTED),
    "ssh": ("SSH authentication", SERIES),
    "other": ("Other (web, FIM, sudo, accounts, agent)", ORANGE),
}
READINESS = "open-source-readiness.md#3-third-party-code-and-data-in-the-repository"
LICENCES = {
    "attack": "ATT&CK Terms of Use; the bundle is not committed (downloaded, SHA-256 pinned)",
    "rules": "GPL-2.0-only (Wazuh ruleset data)",
    "runbooks": "ours (Open Knowledge Format v0.2 layout)",
    "inventory": "ours (lab inventory)",
    "agents": "ours (lab state read from the Wazuh API)",
    "alerts": "ours (lab alerts from the Wazuh indexer)",
    "cards": "ours; quotes ATT&CK and Wazuh rule text under their terms",
}


# --- inputs -----------------------------------------------------------------------------


def load_inputs() -> dict:
    """The sources, as `kg load all --offline` reads them (no lab, no graph)."""
    spec = json.loads(SCENARIOS.read_text(encoding="utf-8"))
    return {
        "scenarios": len(spec["scenarios"]),
        "bundle": json.loads(sources.fetch(attack.PIN).read_bytes()),
        "rules_doc": json.loads(rules.OFFLINE_SNAPSHOT.read_text(encoding="utf-8")),
        "runtime_doc": json.loads(
            runtime.BENCHMARK_SNAPSHOT.read_text(encoding="utf-8")
        ),
        "concepts": [c for c in load_bundle(bundle_root()) if runbooks.is_runbook(c)],
        "cards": corpus.loads(corpus.CORPUS_FILE.read_text(encoding="utf-8")),
    }


# --- statistics -------------------------------------------------------------------------


def _rows(data: GraphData, label: str) -> list[dict]:
    return next((n.rows for n in data.nodes if n.label == label), [])


def _rels(data: GraphData, rtype: str, end: str | None = None) -> list[tuple]:
    return [
        tuple(row)
        for r in data.rels
        if r.type == rtype and (end is None or r.end == end)
        for row in r.rows
    ]


def _triple(start: str, rtype: str, end: str) -> str:
    return f"({start})-[:{rtype}]->({end})"


def _layer(key: str, name: str, source: str, version: str, data: GraphData) -> dict:
    return {
        "key": key,
        "name": name,
        "source": source,
        "version": version,
        "nodes": {n.label: len(n.rows) for n in data.nodes},
        "rels": {_triple(r.start, r.type, r.end): len(r.rows) for r in data.rels},
        "skipped": dict(sorted(data.skipped.items())),
        "rejected": dict(sorted(data.rejected.items())),
        "remapped": {k: sorted(v) for k, v in sorted(data.remapped.items())},
        "unresolved": {k: sorted(v) for k, v in sorted(data.unresolved.items())},
    }


def collect(
    bundle: dict,
    rules_doc: dict,
    runtime_doc: dict,
    concepts: list,
    cards: list,
    scenarios: int,
) -> dict:
    """Every number of docs/dataset.md and the EDA figures."""
    att = attack.parse_bundle(bundle)
    inactive = attack.inactive_techniques(bundle)
    rule_part = rules.snapshot_part(rules_doc)
    rule_data = rule_part.data
    # the snapshot keeps the revoked-by remaps on the DETECTS edges (D7)
    for rid, tid, props in _rels(rule_data, "DETECTS"):
        if props.get("mapping") == "revoked-by":
            rule_data.remapped.setdefault(f"{props['mapped_from']} -> {tid}", [])
            rule_data.remapped[f"{props['mapped_from']} -> {tid}"].append(rid)
    techniques = {row["id"]: row for row in _rows(att, "Technique")}
    rule_rows = {row["id"]: row for row in _rows(rule_data, "Rule")}
    rb = runbooks.parse_runbooks(concepts, set(rule_rows), set(techniques), inactive)
    parts = {p.name: p for p in runtime.snapshot_parts(runtime_doc)}

    layers = [
        _layer("attack", "MITRE ATT&CK Enterprise", attack.SOURCE,
               attack.ATTACK_VERSION, att),
        _layer("rules", "Wazuh ruleset", rule_part.source, rule_part.source_version,
               rule_data),
        _layer("runbooks", "Runbooks", runbooks.SOURCE,
               runbooks.bundle_version(concepts), rb),
    ]  # fmt: skip
    for key in ("inventory", "agents", "alerts"):
        part = parts[key]
        layers.append(_layer(key, key.capitalize(), part.source,
                             part.source_version, part.data))  # fmt: skip
    layers.append(_cards_layer(cards))
    nodes: Counter = Counter()
    rels: Counter = Counter()
    for layer in layers:
        nodes.update(layer["nodes"])
        rels.update(layer["rels"])

    return {
        "layers": layers,
        "nodes": dict(nodes),
        "rels": dict(rels),
        "skipped_attack": _attack_skips(att.skipped),
        "snapshot_created": runtime_doc.get("created"),
        "scenarios": scenarios,
        **_alerts(parts, rule_rows, rule_data, techniques, att, rb),
    }


def _cards_layer(cards: list) -> dict:
    """The retrieval layer: Card nodes and DESCRIBES edges as kg.etl.cards writes
    them, counted without the embeddings."""
    describes = Counter(
        corpus.parse_entity_id(eid)[0] for card in cards for eid in card.entity_ids
    )
    return {
        "key": "cards",
        "name": "Text cards",
        "source": "kg/corpus",
        "version": corpus.version(corpus.dumps(cards)),
        "nodes": {"Card": len(cards)},
        "rels": {
            _triple("Card", "DESCRIBES", lb): describes[lb] for lb in sorted(describes)
        },
        "skipped": {},
        "rejected": {},
        "remapped": {},
        "unresolved": {},
    }


def _attack_skips(skipped: Counter) -> dict:
    """Revoked / deprecated ATT&CK objects per state (all types together)."""
    out: Counter = Counter()
    for reason, n in skipped.items():
        words = reason.split()
        if len(words) == 2 and words[1] in ("revoked", "deprecated"):
            out[words[1]] += n
    return dict(out)


def _alerts(parts, rule_rows, rule_data, techniques, att, rb) -> dict:
    inv, agents, alerts_part = parts["inventory"], parts["agents"], parts["alerts"]
    alerts = {row["id"]: row for row in _rows(alerts_part.data, "Alert")}
    host_of = {a: h for a, h, _ in _rels(alerts_part.data, "RAISED_ON")}
    rule_of = {a: r for a, r, _ in _rels(alerts_part.data, "TRIGGERED_BY")}
    team_of = {h: t for h, t, _ in _rels(inv.data, "OWNED_BY")}
    agent_rows = {row["id"]: row for row in _rows(agents.data, "Agent")}
    agent_of = {h: agent_rows[a] for h, a, _ in _rels(agents.data, "RUNS_AGENT")}
    detects: dict[int, list[str]] = defaultdict(list)
    for rid, tid, _ in _rels(rule_data, "DETECTS"):
        detects[rid].append(tid)
    tactic_names = {row["id"]: row["name"] for row in _rows(att, "Tactic")}
    tactics: dict[str, list[str]] = defaultdict(list)
    for tid, ta, _ in _rels(att, "IN_TACTIC"):
        tactics[tid].append(tactic_names[ta])
    runbooks_of: dict[int, list[str]] = defaultdict(list)
    for rbid, rid, _ in _rels(rb, "COVERS", "Rule"):
        runbooks_of[rid].append(rbid)

    def category(alert: dict) -> str:
        return CATEGORY_OF.get(alert.get("decoder"), "other")

    by_host: dict[str, Counter] = defaultdict(Counter)
    by_day: dict[str, Counter] = defaultdict(Counter)
    by_level: dict[int, Counter] = defaultdict(Counter)
    for aid, alert in alerts.items():
        by_host[host_of[aid]][category(alert)] += 1
        by_day[alert["timestamp"][:10]][category(alert)] += 1
        if "level" in alert:
            by_level[alert["level"]][category(alert)] += 1
    hosts = []
    for row in sorted(_rows(inv.data, "Host"), key=lambda r: r["id"]):
        agent = agent_of.get(row["id"])
        hosts.append(
            {
                "id": row["id"],
                "role": row.get("role"),
                "criticality": row.get("criticality"),
                "team": team_of.get(row["id"]),
                "agent": agent["status"] if agent else None,
                "monitored": bool(row.get("should_be_monitored")),
                "alerts": sum(by_host[row["id"]].values()),
                "categories": dict(by_host[row["id"]]),
            }
        )

    fired: dict[int, list[str]] = defaultdict(list)
    for aid, rid in rule_of.items():
        fired[rid].append(aid)
    rule_list = []
    for rid, aids in fired.items():
        rule = rule_rows[rid]
        decoders = Counter(alerts[a].get("decoder") or DASH for a in aids)
        rule_list.append(
            {
                "id": rid,
                "level": rule["level"],
                "description": rule.get("description"),
                "decoder": decoders.most_common(1)[0][0],
                "category": CATEGORY_OF.get(decoders.most_common(1)[0][0], "other"),
                "alerts": len(aids),
                "techniques": sorted(detects.get(rid, [])),
                "runbooks": sorted(runbooks_of.get(rid, [])),
            }
        )
    rule_list.sort(key=lambda r: (-r["alerts"], r["id"]))

    tech_alerts: dict[str, set] = defaultdict(set)
    tech_rules: dict[str, set] = defaultdict(set)
    tech_hosts: dict[str, set] = defaultdict(set)
    for aid, rid in rule_of.items():
        for tid in detects.get(rid, []):
            tech_alerts[tid].add(aid)
            tech_rules[tid].add(rid)
            tech_hosts[tid].add(host_of[aid])
    tech_list = sorted(
        (
            {
                "id": tid,
                "name": techniques[tid]["name"],
                "tactics": sorted(tactics.get(tid, [])),
                "alerts": len(aids),
                "rules": sorted(tech_rules[tid]),
                "hosts": sorted(tech_hosts[tid]),
            }
            for tid, aids in tech_alerts.items()
        ),
        key=lambda t: (-t["alerts"], t["id"]),
    )

    optional = Counter(
        key
        for alert in alerts.values()
        for key in alert
        if key not in ("id", "timestamp", "level", "decoder", "agent_id")
    )
    return {
        "alerts": len(alerts),
        "hosts": hosts,
        "days": {d: dict(c) for d, c in sorted(by_day.items())},
        "level_categories": {lv: dict(c) for lv, c in sorted(by_level.items())},
        "levels": dict(
            sorted(Counter(a["level"] for a in alerts.values() if "level" in a).items())
        ),
        "decoders": dict(
            sorted(
                Counter(a.get("decoder") or DASH for a in alerts.values()).items(),
                key=lambda kv: (-kv[1], kv[0]),
            )
        ),
        "rules": rule_list,
        "techniques": tech_list,
        "fields": dict(sorted(optional.items(), key=lambda kv: (-kv[1], kv[0]))),
        "revalidated_rejected": sum(alerts_part.data.rejected.values()),
    }


def summary(stats: dict) -> dict:
    """The headline numbers the titles and the page quote."""
    total = stats["alerts"]
    config = sum(h["categories"].get("config", 0) for h in stats["hosts"])
    sca = stats["decoders"].get("sca", 0)
    high = sum(n for level, n in stats["levels"].items() if level >= HIGH)
    top = sum(r["alerts"] for r in stats["rules"][:TOP_RULES])
    return {
        "alerts": total,
        "hosts_with_alerts": sum(1 for h in stats["hosts"] if h["alerts"]),
        "hosts": len(stats["hosts"]),
        "days": len(stats["days"]),
        "rules": len(stats["rules"]),
        "techniques": len(stats["techniques"]),
        "sca": sca,
        "sca_pct": _pct(sca, total),
        "config": config,
        "config_pct": _pct(config, total),
        "high": high,
        "high_pct": _pct(high, total, 1),
        "top": top,
        "top_pct": _pct(top, total),
        "nodes": sum(stats["nodes"].values()),
        "rels": sum(stats["rels"].values()),
    }


def _pct(part: int, whole: int, digits: int = 0) -> str:
    return f"{100 * part / whole:.{digits}f} %" if whole else DASH


# --- the page ---------------------------------------------------------------------------


def _day(day: str) -> str:
    months = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
    return f"{months[int(day[5:7]) - 1]} {int(day[8:10])}"


def _rule_name(rule: dict) -> str:
    """Rule description; the SCA rules have templated ones ($(sca.check.title))."""
    text = rule.get("description") or ""
    if "$(" in text:
        return "SCA summary" if "summary" in text.lower() else "SCA check result"
    return text.rstrip(".")


def render(stats: dict) -> str:
    s = summary(stats)
    layers = {layer["key"]: layer for layer in stats["layers"]}
    lines = [
        "# The dataset",
        "",
        "<!-- Generated by `uv run kg analysis eda` (kg/kg/analysis/eda.py) from the "
        "committed sources; do not edit by hand. -->",
        "",
        f"One knowledge graph of a small Wazuh lab: **{s['nodes']} nodes and "
        f"{s['rels']} relationships** from the seven inputs below. The lab part is "
        f"**{s['alerts']} alerts** raised on {s['hosts_with_alerts']} of "
        f"{s['hosts']} hosts over {s['days']} days by {s['rules']} distinct rules, "
        f"mapped to {s['techniques']} ATT&CK techniques. "
        f"{s['sca_pct']} of the alerts are SCA configuration checks.",
        "",
        "Every number on this page is computed from the files `kg load all --offline` "
        "reads, with the loaders' own parse functions: the pinned ATT&CK bundle, "
        "`kg/data/snapshots/rules-4.14.9.json`, "
        "`kg/data/snapshots/runtime-2026-11-18.json` (the benchmark's frozen state, "
        "D12), the runbooks in `knowledge/runbooks/` and "
        "`kg/data/corpus/cards.jsonl`. The ontology is in [ontology.md](ontology.md).",
        "",
        "![1678 alerts at a glance](figures/eda.png)",
        "",
        "The four panels are also separate slides: "
        + ", ".join(f"[{p}](figures/{p}.png)" for p in PANELS)
        + ".",
        "",
        "## Sources",
        "",
    ]
    rows = []
    for layer in stats["layers"]:
        rows.append(
            [
                layer["name"],
                f"`{layer['source']}`",
                str(layer["version"]),
                ", ".join(f"{label} {n}" for label, n in layer["nodes"].items()),
                str(sum(layer["rels"].values())),
                LICENCES[layer["key"]],
            ]
        )
    lines += table(
        ["layer", "source", "version", "nodes", "relationships", "licence"],
        rows,
        "llllrl",
    )
    lines += [
        "",
        f"Licences and what they require: [open-source-readiness.md]({READINESS}). "
        "The runtime layer (inventory, agents, alerts) was read from the lab on "
        f"{stats['snapshot_created']} and frozen in the snapshot.",
        "",
        "## Cleaning",
        "",
    ]
    lines += _cleaning(stats, layers)
    lines += ["", "## Size", "", "### Nodes per label", ""]
    lines += table(
        ["label", "nodes"],
        [[label, str(n)] for label, n in stats["nodes"].items()]
        + [["**total**", f"**{s['nodes']}**"]],
        "lr",
    )
    lines += ["", "### Relationships per type", ""]
    lines += table(
        ["relationship", "count"],
        [[f"`{t}`", str(n)] for t, n in stats["rels"].items()]
        + [["**total**", f"**{s['rels']}**"]],
        "lr",
    )
    lines += ["", "### Alerts per host", ""]
    names = {key: name for key, (name, _) in CATEGORIES.items()}
    lines += table(
        ["host", "role", "criticality", "team", "agent", "alerts",
         *[names[k].split(" (")[0] for k in CATEGORIES]],
        [
            [
                h["id"], h["role"] or DASH, h["criticality"] or DASH,
                h["team"] or DASH, h["agent"] or "none", str(h["alerts"]),
                *[str(h["categories"].get(k, 0)) for k in CATEGORIES],
            ]
            for h in stats["hosts"]
        ],
        "lllllrrrr",
    )  # fmt: skip
    lines += [
        "",
        "Categories by decoder: " + "; ".join(names.values()) + ".",
        "",
        "### Alerts per day",
        "",
    ]
    lines += table(
        ["day", "alerts", *[names[k].split(" (")[0] for k in CATEGORIES]],
        [
            [day, str(sum(c.values())), *[str(c.get(k, 0)) for k in CATEGORIES]]
            for day, c in stats["days"].items()
        ],
        "lrrrr",
    )
    lines += ["", "### Alerts per rule level", ""]
    lines += table(
        ["level", "alerts", "share"],
        [
            [f"**{lv}**" if lv >= HIGH else str(lv), str(n), _pct(n, s["alerts"], 1)]
            for lv, n in stats["levels"].items()
        ],
        "rrr",
    )
    lines += [
        "",
        f"Level {HIGH} and above: **{s['high']} alerts ({s['high_pct']})**.",
        "",
        "### Alerts per decoder",
        "",
    ]
    lines += table(
        ["decoder", "category", "alerts", "share"],
        [
            [f"`{d}`", names[CATEGORY_OF.get(d, "other")].split(" (")[0], str(n),
             _pct(n, s["alerts"], 1)]
            for d, n in stats["decoders"].items()
        ],
        "llrr",
    )  # fmt: skip
    lines += ["", f"### The {s['rules']} rules that fired", ""]
    lines += table(
        ["rule", "level", "description", "decoder", "alerts", "techniques", "runbook"],
        [
            [
                str(r["id"]), str(r["level"]), _rule_name(r), f"`{r['decoder']}`",
                str(r["alerts"]), ", ".join(r["techniques"]) or DASH,
                ", ".join(r["runbooks"]) or DASH,
            ]
            for r in stats["rules"]
        ],
        "rrllrll",
    )  # fmt: skip
    lines += [
        "",
        f"The top {TOP_RULES} rules raise {s['top']} alerts ({s['top_pct']}). "
        "Rule descriptions of the SCA rules are templates in the ruleset "
        "(`$(sca.policy): $(sca.check.title)`); the alert's own title is free text "
        "the loader does not read (D11).",
        "",
        f"### The {s['techniques']} detected techniques",
        "",
    ]
    lines += table(
        ["technique", "name", "tactics", "alerts", "rules", "hosts"],
        [
            [
                t["id"], t["name"], ", ".join(t["tactics"]), str(t["alerts"]),
                ", ".join(map(str, t["rules"])), ", ".join(t["hosts"]),
            ]
            for t in stats["techniques"]
        ],
        "lllrll",
    )  # fmt: skip
    lines += [
        "",
        "An alert counts once per technique; one alert can map to several techniques "
        "(rule 5760 detects T1110.001 and T1021.004).",
        "",
        "### Optional alert fields",
        "",
        "Present on how many of the "
        f"{s['alerts']} alerts (every alert has id, timestamp, level, decoder and "
        "agent_id): "
        + ", ".join(f"`{k}` {n}" for k, n in stats["fields"].items())
        + ".",
        "",
        "## Known limitations",
        "",
    ]
    lines += _limitations(stats, s)
    return "\n".join(lines) + "\n"


def _cleaning(stats: dict, layers: dict) -> list[str]:
    att, rul, rbk = layers["attack"], layers["rules"], layers["runbooks"]
    skips = stats["skipped_attack"]
    rel_skips: Counter = Counter()
    for reason, n in att["skipped"].items():
        if reason.startswith("relationship"):
            outside = reason.endswith("(not in ontology v1)")
            rel_skips["outside" if outside else "inactive"] += n
    remaps = rul["remapped"]
    lines = [
        f"- **ATT&CK.** {skips.get('revoked', 0)} revoked and "
        f"{skips.get('deprecated', 0)} deprecated objects of the four loaded types "
        "(techniques, tactics, mitigations, groups) are skipped, as the ATT&CK data "
        f"guide recommends. Relationships skipped: {rel_skips['outside']} of types "
        "outside ontology v1 (software, campaigns, detection strategies, revoked-by) "
        f"and {rel_skips['inactive']} that touch a skipped object.",
        f"- **Revoked ids follow revoked-by** (D7). {len(remaps)} revoked "
        f"technique ids named by rules map to their replacement on "
        f"{sum(len(v) for v in remaps.values())} DETECTS edges ("
        + "; ".join(
            f"{k}: {len(v)} rule{'s' if len(v) > 1 else ''}" for k, v in remaps.items()
        )
        + "); the edge keeps `mapped_from`. Runbooks: "
        + (
            "; ".join(f"{k}: {', '.join(v)}" for k, v in rbk["remapped"].items())
            or "none"
        )
        + ".",
        f"- **Rules.** {rul['nodes']['Rule']} rules; CHILD_OF comes from `if_sid` and "
        "`if_matched_sid`, `if_group` stays a property. Rule ids are integers in the "
        "graph; an alert's `rule.id` is a string in the indexer and becomes an "
        "integer that must be a Rule of the graph, or the alert is skipped.",
        "- **Runbooks.** COVERS only from explicit front matter (`wazuh_rules`, "
        "`mitre_techniques`); unresolved references: "
        + (", ".join(rbk["unresolved"]) or "none")
        + ".",
        "- **Alerts** (D11). The loader asks the indexer only for allowlisted fields, "
        "so free text (`full_log`, `rule.description`, commands, diffs) never reaches "
        "the graph; every field is validated (ids, UTC timestamps, IPs, ports, user "
        "names, URL paths without query, normalised file paths). At the 2026-11-18 "
        "load, 192 alerts raised on `wazuh.manager` (agent 000, not an inventory host) "
        "were skipped and 15 `srcuser` values rejected (the injected user name); those "
        "two counts are from the load report (D11), the snapshot holds only what was "
        "kept. Snapshot rows are validated again on every load: "
        f"{stats['revalidated_rejected']} values rejected now.",
    ]
    return lines


def _limitations(stats: dict, s: dict) -> list[str]:
    hosts = stats["hosts"]
    no_agent = [h["id"] for h in hosts if h["agent"] is None]
    disconnected = [h["id"] for h in hosts if h["agent"] == "disconnected"]
    days = list(stats["days"])
    return [
        f"- **One small synthetic lab.** {s['hosts']} hosts, "
        f"{s['hosts'] - len(no_agent)} with a Wazuh agent "
        f"({', '.join(no_agent)} have none; {', '.join(disconnected)}'s agent is "
        "disconnected). Nothing here generalises to a real SOC's volume or mix.",
        "- **Scripted activity.** The alerts come from scripted attacks "
        f"(`lab.sh alerts` and the {stats['scenarios']} scenarios of "
        "`lab/scenarios/spec.json`), not "
        "from real adversaries; each technique appears because a script produced it.",
        f"- **{s['days']} days, with gaps:** "
        + ", ".join(f"{_day(d)} ({sum(stats['days'][d].values())})" for d in days)
        + ". No time series analysis is meaningful.",
        f"- **Configuration checks dominate.** SCA alone is {s['sca_pct']} of the "
        f"alerts, configuration checks with rootcheck {s['config_pct']}; they carry no "
        "ATT&CK technique. Volume therefore says little about attack activity.",
        f"- **A snapshot, not live.** The runtime layer is frozen at "
        f"{stats['snapshot_created']}: the benchmark and this page see the same "
        "state, and nothing after it.",
        "- **Mappings taken as given.** Rule -> technique edges are Wazuh's own "
        "ATT&CK mappings (some are loose: rule 31516 'Suspicious URL access' maps to "
        "T1055 Process Injection); runbook coverage is what the runbooks' front "
        "matter declares; ThreatGroup USES edges are ATT&CK's global intelligence, "
        "not observed in the lab.",
        "- **No free text.** Alert text fields are dropped by design (D11), so "
        "content-based analyses (log messages, commands) are not possible.",
    ]


# --- figures ----------------------------------------------------------------------------


def figures(stats: dict, out: Path) -> list[Path]:
    """eda.png (2 x 2) and one slide per panel."""
    plt = pyplot()
    s = summary(stats)
    out.mkdir(parents=True, exist_ok=True)
    panels = (_hosts, _days, _levels, _rules)
    written = []

    fig = figure(plt)
    axes = [
        fig.add_axes(box)
        for box in (
            (0.125, 0.525, 0.33, 0.29),
            (0.6, 0.525, 0.38, 0.29),
            (0.045, 0.07, 0.3, 0.33),
            (0.665, 0.07, 0.2, 0.33),
        )
    ]
    for panel, ax in zip(panels, axes, strict=True):
        panel(ax, stats, s, small=True)
    fig.text(
        0.02, 0.955,
        f"{s['alerts']} alerts · {s['hosts_with_alerts']} hosts · {s['days']} days · "
        f"{s['rules']} rules: {s['sca_pct']} are SCA configuration checks",
        fontsize=21, va="center",
    )  # fmt: skip
    _legend(fig, 0.9, small=True)
    written.append(save(plt, fig, out / "eda.png"))

    titles = {
        "eda-hosts": f"Alerts per host: {s['config_pct']} are configuration checks",
        "eda-days": f"Alerts per day: {s['days']} days of scripted lab activity",
        "eda-levels": f"Rule level: {s['high']} alerts ({s['high_pct']}) at level "
        f"{HIGH} or higher",
        "eda-rules": f"Top {TOP_RULES} of {s['rules']} rules raise {s['top_pct']} of "
        "the alerts",
    }
    boxes = {
        "eda-hosts": (0.25, 0.12, 0.7, 0.66),
        "eda-days": (0.08, 0.12, 0.88, 0.66),
        "eda-levels": (0.08, 0.12, 0.88, 0.7),
        "eda-rules": (0.4, 0.08, 0.46, 0.7),
    }
    for name, panel in zip(PANELS, panels, strict=True):
        fig = figure(plt)
        ax = fig.add_axes(boxes[name])
        panel(ax, stats, s, small=False)
        fig.text(0.02, 0.94, titles[name], fontsize=26, va="center")
        _legend(fig, 0.875, small=False)
        if name == "eda-rules":
            fig.text(0.02, 0.03, "After the count: the runbook that covers the rule.",
                     fontsize=15, color=INK_2, va="center")  # fmt: skip
        written.append(save(plt, fig, out / f"{name}.png"))
    return written


def _fs(small: bool) -> dict:
    """Font sizes in points (MIN_PT is the floor on a 1920 x 1080 slide)."""
    return (
        {"tick": 13, "label": 13, "title": 16, "note": MIN_PT + 1}
        if small
        else {"tick": 18, "label": 18, "title": 20, "note": 16}
    )


def _legend(fig, y: float, small: bool) -> None:
    from matplotlib.patches import Patch

    handles = [Patch(color=color, label=name) for name, color in CATEGORIES.values()]
    fig.legend(
        handles=handles, loc="center left", bbox_to_anchor=(0.015, y), ncol=3,
        frameon=False, fontsize=13 if small else 15, handlelength=1.2,
        columnspacing=1.5,
    )  # fmt: skip


def _clean(ax, grid_axis: str) -> None:
    from kg.analysis import GRID

    ax.grid(True, axis=grid_axis, color=GRID, lw=1)
    ax.set_axisbelow(True)
    ax.tick_params(length=0)
    for spine in ax.spines.values():
        spine.set_visible(False)


def _stack(ax, positions, counts: list[dict], horizontal: bool, width: float) -> None:
    """Stacked bars by category with a thin surface gap between segments."""
    base = [0] * len(positions)
    for key, (_, color) in CATEGORIES.items():
        values = [c.get(key, 0) for c in counts]
        draw = ax.barh if horizontal else ax.bar
        kwargs = {"left" if horizontal else "bottom": base}
        draw(positions, values, width, color=color, edgecolor=SURFACE, linewidth=1.5,
             **kwargs)  # fmt: skip
        base = [b + v for b, v in zip(base, values, strict=True)]


def _hosts(ax, stats: dict, s: dict, small: bool) -> None:
    fs = _fs(small)
    hosts = sorted(stats["hosts"], key=lambda h: (h["alerts"], h["id"]))
    y = list(range(len(hosts)))
    _stack(ax, y, [h["categories"] for h in hosts], horizontal=True, width=0.62)
    top = max(h["alerts"] for h in hosts)
    for yi, h in zip(y, hosts, strict=True):
        if h["agent"] is None:
            note = "0  (no agent)" if h["monitored"] else "0  (not monitored)"
            color = INK_2
        elif h["agent"] != "active":
            note, color = f"{h['alerts']}  (agent {h['agent']})", "#0b0b0b"
        else:
            note, color = str(h["alerts"]), "#0b0b0b"
        ax.text(h["alerts"] + top * 0.015, yi, note, va="center",
                fontsize=fs["label"], color=color)  # fmt: skip
    ax.set_yticks(y, [h["id"] for h in hosts], fontsize=fs["tick"])
    ax.set_xlim(0, top * 1.45)
    ax.tick_params(axis="x", labelsize=fs["tick"])
    _clean(ax, "x")
    if small:
        ax.set_title("Alerts per host", loc="left", fontsize=fs["title"], pad=10)


def _days(ax, stats: dict, s: dict, small: bool) -> None:
    fs = _fs(small)
    days = list(stats["days"])
    x = list(range(len(days)))
    counts = [stats["days"][d] for d in days]
    _stack(ax, x, counts, horizontal=False, width=0.6)
    top = max(sum(c.values()) for c in counts)
    for xi, c in zip(x, counts, strict=True):
        ax.text(xi, sum(c.values()) + top * 0.02, str(sum(c.values())), ha="center",
                va="bottom", fontsize=fs["label"])  # fmt: skip
    ax.set_xticks(x, [_day(d) for d in days], fontsize=fs["tick"])
    ax.set_ylim(0, top * 1.15)
    ax.tick_params(axis="y", labelsize=fs["tick"])
    _clean(ax, "y")
    if small:
        ax.set_title("Alerts per day, 2026 (none in between)",
                     loc="left", fontsize=fs["title"], pad=10)  # fmt: skip
    else:
        ax.text(1, -0.1, "2026; none on the days between", transform=ax.transAxes,
                ha="right", va="top", fontsize=fs["note"], color=INK_2)  # fmt: skip


def _levels(ax, stats: dict, s: dict, small: bool) -> None:
    fs = _fs(small)
    levels = stats["levels"]
    lo, hi = min(levels), max(levels)
    xs = list(range(lo, hi + 1))
    values = [levels.get(x, 0) for x in xs]
    ax.axvspan(HIGH - 0.5, hi + 0.5, color=BAND, zorder=0, lw=0)
    _stack(ax, xs, [stats["level_categories"].get(x, {}) for x in xs],
           horizontal=False, width=0.62)  # fmt: skip
    top = max(values)
    for x, v in zip(xs, values, strict=True):
        if v:
            ax.text(x, v + top * 0.02, str(v), ha="center", va="bottom",
                    fontsize=fs["label"])  # fmt: skip
    ax.text(HIGH - 0.65, top * 1.1,
            f"level ≥ {HIGH}: {s['high']} alerts\n({s['high_pct']})",
            fontsize=fs["label"], ha="right", va="top")  # fmt: skip
    ax.set_xticks(xs, [str(x) for x in xs], fontsize=fs["tick"])
    ax.set_xlim(lo - 0.6, hi + 0.6)
    ax.set_ylim(0, top * 1.15)
    ax.tick_params(axis="y", labelsize=fs["tick"])
    ax.set_xlabel("Wazuh rule level", fontsize=fs["label"])
    _clean(ax, "y")
    if small:
        ax.set_title("Alerts per rule level", loc="left", fontsize=fs["title"], pad=10)


def _rules(ax, stats: dict, s: dict, small: bool) -> None:
    fs = _fs(small)
    top_rules = stats["rules"][:TOP_RULES][::-1]
    y = list(range(len(top_rules)))
    ax.barh(y, [r["alerts"] for r in top_rules], 0.62,
            color=[CATEGORIES[r["category"]][1] for r in top_rules],
            edgecolor=SURFACE, linewidth=1.5)  # fmt: skip
    top = max(r["alerts"] for r in top_rules)
    for yi, r in zip(y, top_rules, strict=True):
        note = str(r["alerts"])
        if r["runbooks"]:
            note += "  " + ", ".join(rb.split("/")[-1] for rb in r["runbooks"])
        ax.text(r["alerts"] + top * 0.02, yi, note, va="center",
                fontsize=fs["label"])  # fmt: skip
    width = 22 if small else 28
    labels = [
        f"{r['id']}  {_short(_rule_name(r), width)} (L{r['level']})" for r in top_rules
    ]
    ax.set_yticks(y, labels, fontsize=fs["tick"] if small else 16)
    ax.set_xlim(0, top * (1.9 if small else 1.6))
    ax.tick_params(axis="x", labelsize=fs["tick"])
    _clean(ax, "x")
    if small:
        ax.set_title(f"Top {TOP_RULES} rules (with their runbook)", loc="left",
                     fontsize=fs["title"], pad=10)  # fmt: skip


def _short(text: str, width: int) -> str:
    return text if len(text) <= width else text[: width - 1].rstrip() + "…"


def run(doc: Path = DOC, figures_dir: Path = FIGURES) -> tuple[dict, list[Path]]:
    """Statistics -> the page and the figures; (statistics, written paths)."""
    stats = collect(**load_inputs())
    doc.write_text(render(stats), encoding="utf-8")
    return stats, [doc, *figures(stats, figures_dir)]
