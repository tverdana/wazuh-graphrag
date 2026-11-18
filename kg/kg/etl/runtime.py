"""Runtime layer of the lab: Team, Host, Agent, Alert (D11-D12 in docs/decisions.md).

Three parts, written in this order:
- inventory: Team, Host, (Host)-[:OWNED_BY]->(Team) from the asset inventory
  file of asset_agent, read directly (no LLM, no A2A hop);
- agents: Agent, (Host)-[:RUNS_AGENT]->(Agent) from GET /agents of the Wazuh
  server API (read-only identity, via wazuh_mcp); agent 000 is the manager;
- alerts: Alert, (Alert)-[:RAISED_ON]->(Host), (Alert)-[:TRIGGERED_BY]->(Rule)
  from wazuh-alerts-* (read-only indexer identity). Only the allowlisted fields
  of kg.etl.fields are requested; values are validated there.

The runtime layer is a snapshot of the lab, so a load replaces it: nodes of
these labels that the current state no longer has are deleted. A snapshot file
(`kg snapshot`) holds the loaded layer; `kg load runtime --from-snapshot FILE`
rebuilds the same graph without the lab.
"""

import asyncio
import json
import os
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from wazuh_mcp.clients import WazuhApi, WazuhIndexer
from wazuh_mcp.settings import load_settings

from kg.etl import GraphData, LoadError, LoadReport, fields, rules, write_graph
from kg.writer import GraphWriter, Nodes, Rels

ROOT = Path(__file__).resolve().parents[3]
DEFAULT_INVENTORY = ROOT / "asset_agent" / "asset_agent" / "inventory.json"
SNAPSHOT_DIR = Path(__file__).resolve().parents[2] / "data" / "snapshots"
SNAPSHOT_FORMAT = "wazuh-kg-runtime/1"

INVENTORY_SOURCE = "inventory/asset_agent"
AGENTS_SOURCE = "wazuh-api/agents"
ALERTS_SOURCE = "wazuh-indexer/wazuh-alerts"
MANAGER_AGENT_ID = "000"

API_PAGE = 500
ALERT_PAGE = 1000
MAX_ALERTS = 50_000  # the lab has ~2k; a guard against loading a real SIEM's history
AGENT_SELECT = "id,name,status,os.name,os.version,version,lastKeepAlive"

# part -> (labels, relationship triples), in write order
PARTS = {
    "inventory": (("Team", "Host"), (("Host", "OWNED_BY", "Team"),)),
    "agents": (("Agent",), (("Host", "RUNS_AGENT", "Agent"),)),
    "alerts": (
        ("Alert",),
        (("Alert", "RAISED_ON", "Host"), ("Alert", "TRIGGERED_BY", "Rule")),
    ),
}


@dataclass
class Part:
    name: str
    source: str
    source_version: str
    data: GraphData


# --- inventory --------------------------------------------------------------------


def inventory_path() -> Path:
    return Path(os.environ.get("ASSET_INVENTORY", DEFAULT_INVENTORY))


def parse_inventory(doc: dict) -> Part:
    data = GraphData(replace=True)
    teams: dict[str, dict] = {}
    hosts, owned_by = [], []
    for entry in doc.get("hosts", []):
        name = fields.host(entry.get("host"))  # our own file, still checked
        owner, contact = entry.get("owner"), entry.get("contact")
        if not owner:
            raise LoadError(f"inventory host {name} has no owner")
        team = teams.setdefault(owner, {"id": owner, "contact": contact})
        if team["contact"] != contact:
            raise LoadError(f"team {owner!r} has two contacts in the inventory")
        hosts.append(
            {
                "id": name,
                "role": entry.get("role"),
                "criticality": entry.get("criticality"),
                "should_be_monitored": bool(entry.get("should_be_monitored")),
            }
        )
        owned_by.append((name, owner, {}))
    data.nodes = [Nodes("Team", list(teams.values())), Nodes("Host", hosts)]
    data.rels = [Rels("Host", "OWNED_BY", "Team", owned_by)]
    version = doc.get("updated")
    if not version:
        raise LoadError("the inventory has no `updated` date")
    return Part("inventory", INVENTORY_SOURCE, version, data)


# --- agents -----------------------------------------------------------------------


def parse_agents(items: list[dict], host_ids: set[str], version: str) -> Part:
    data = GraphData(replace=True)
    agents, runs_agent = [], []
    for item in sorted(items, key=lambda a: str(a.get("id"))):
        if item.get("id") == MANAGER_AGENT_ID:
            data.skipped["agent 000 is the Wazuh manager"] += 1
            continue
        try:
            agent_id = fields.agent_id(item.get("id"))
            name = fields.host(item.get("name"))
        except fields.Rejected as e:
            data.skipped[f"agent with an invalid id or name ({e})"] += 1
            continue
        os_info = item.get("os") or {}
        os_name = " ".join(
            str(os_info[k]) for k in ("name", "version") if os_info.get(k)
        )
        row = {
            "id": agent_id,
            "name": name,
            "status": item.get("status"),
            "os": os_name or None,
            "version": _version(item.get("version")),
            "last_keep_alive": item.get("lastKeepAlive"),
        }
        agents.append({k: v for k, v in row.items() if v is not None})
        if name in host_ids:
            runs_agent.append((name, agent_id, {}))
        else:
            data.skipped["agent without an inventory host (no RUNS_AGENT)"] += 1
    data.nodes = [Nodes("Agent", agents)]
    data.rels = [Rels("Host", "RUNS_AGENT", "Agent", runs_agent)]
    return Part("agents", AGENTS_SOURCE, version, data)


def _version(text: Any) -> str | None:
    try:
        return rules.manager_version(text) if text else None
    except LoadError:
        return None


# --- alerts -----------------------------------------------------------------------


def parse_alerts(
    hits: Iterable[dict], host_ids: set[str], rule_ids: set[int], version: str
) -> Part:
    data = GraphData(replace=True)
    alerts, raised_on, triggered_by = [], [], []
    seen: set[str] = set()
    for hit in hits:
        source = hit.get("_source") or {}
        rejected: Counter = Counter()  # counted only if the alert is kept
        row = fields.alert_row(hit.get("_id"), source, rejected)
        missing = [p for p in fields.REQUIRED if p not in row]
        if missing:
            data.skipped[f"alert without a valid {', '.join(missing)}"] += 1
            continue
        try:
            host = fields.host(fields.get(source, "agent.name"))
        except fields.Rejected:
            data.skipped["alert with an invalid agent name"] += 1
            continue
        if host not in host_ids:
            data.skipped[f"alert raised on {host} (not an inventory host)"] += 1
            continue
        rule_id = str(fields.get(source, "rule.id") or "")
        if not rule_id.isdigit() or int(rule_id) not in rule_ids:
            data.skipped["alert of a rule that is not in the graph"] += 1
            continue
        if row["id"] in seen:  # the same document id in two indices
            data.skipped["duplicate alert id"] += 1
            continue
        seen.add(row["id"])
        data.rejected.update(rejected)
        alerts.append(row)
        raised_on.append((row["id"], host, {}))
        triggered_by.append((row["id"], int(rule_id), {}))
    data.nodes = [Nodes("Alert", alerts)]
    data.rels = [
        Rels("Alert", "RAISED_ON", "Host", raised_on),
        Rels("Alert", "TRIGGERED_BY", "Rule", triggered_by),
    ]
    return Part("alerts", ALERTS_SOURCE, version, data)


async def fetch_agents(api: WazuhApi) -> tuple[list[dict], str]:
    """All agents (paged) and the manager's Wazuh version."""
    agents: list[dict] = []
    while True:
        items, total = await api.items(
            "/agents", select=AGENT_SELECT, limit=API_PAGE, offset=len(agents)
        )
        agents += items
        if not items or len(agents) >= total:
            break
    manager = [a for a in agents if a.get("id") == MANAGER_AGENT_ID]
    return agents, rules.manager_version(manager[0].get("version") if manager else "")


async def fetch_alerts(indexer: WazuhIndexer) -> list[dict]:
    """Every alert, allowlisted fields only, paged with search_after.

    Sorted by timestamp, then the alert's own `id` (unique per manager) as the
    tie-breaker; OpenSearch advises against `_id` there.
    """
    hits: list[dict] = []
    body: dict[str, Any] = {
        "size": ALERT_PAGE,
        "track_total_hits": True,
        "query": {"match_all": {}},
        "sort": [{"timestamp": "asc"}, {"id": "asc"}],
        "_source": {"includes": fields.SOURCE_FIELDS},
    }
    while True:
        result = await indexer.search(body)
        page = result["hits"]["hits"]
        total = result["hits"]["total"]["value"]
        if total > MAX_ALERTS:
            raise LoadError(f"{total} alerts in the indexer, more than {MAX_ALERTS}")
        hits += page
        if len(page) < ALERT_PAGE:
            return hits
        body["search_after"] = page[-1]["sort"]


async def _fetch_lab() -> tuple[list[dict], str, list[dict]]:
    settings = load_settings()
    api, indexer = WazuhApi(settings), WazuhIndexer(settings)
    try:
        agents, version = await fetch_agents(api)
        return agents, version, await fetch_alerts(indexer)
    finally:
        await api.aclose()
        await indexer.aclose()


def lab_parts(rule_ids: set[int]) -> list[Part]:
    inventory = parse_inventory(json.loads(inventory_path().read_text()))
    host_ids = {row["id"] for row in inventory.data.nodes[1].rows}
    agents, version, hits = asyncio.run(_fetch_lab())
    return [
        inventory,
        parse_agents(agents, host_ids, version),
        parse_alerts(hits, host_ids, rule_ids, version),
    ]


# --- snapshot ---------------------------------------------------------------------

PROVENANCE = ("source", "source_version", "content_hash")
STATIC_SOURCES_QUERY = (
    "MATCH (n:Rule|Technique) RETURN DISTINCT head(labels(n)) AS label, "
    "n.source AS source, n.source_version AS version ORDER BY label"
)


def export_snapshot(graph) -> dict:
    """The runtime layer as it is in the graph: nodes and relationships per part."""
    parts = []
    for name, (labels, triples) in PARTS.items():
        nodes, provenance = {}, set()
        for label in labels:
            rows = graph.query(
                f"MATCH (n:{label}) RETURN properties(n) AS p ORDER BY n.id"
            )
            props = [r["p"] for r in rows]
            provenance |= {(p.get("source"), p.get("source_version")) for p in props}
            nodes[label] = [
                {k: v for k, v in sorted(p.items()) if k not in PROVENANCE}
                for p in props
            ]
        if len(provenance) > 1:
            raise LoadError(f"{name}: nodes from several sources {sorted(provenance)}")
        source, version = provenance.pop() if provenance else (None, None)
        rels = []
        for start, rtype, end in triples:
            rows = graph.query(
                f"MATCH (a:{start})-[r:{rtype}]->(b:{end}) "
                "RETURN a.id AS a, b.id AS b, properties(r) AS p ORDER BY a, b"
            )
            rels.append(
                {
                    "start": start,
                    "type": rtype,
                    "end": end,
                    "rows": [[r["a"], r["b"], r["p"]] for r in rows],
                }
            )
        parts.append(
            {
                "name": name,
                "source": source,
                "source_version": version,
                "nodes": nodes,
                "rels": rels,
            }
        )
    return {
        "format": SNAPSHOT_FORMAT,
        "created": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "static_layer": {
            r["label"]: f"{r['source']} {r['version']}"
            for r in graph.query(STATIC_SOURCES_QUERY)
        },
        "parts": parts,
    }


def dumps(snapshot: dict) -> str:
    """JSON with one node or relationship per line, so the committed file diffs well."""

    def one(value: Any) -> str:
        return json.dumps(value, sort_keys=True, ensure_ascii=True)

    def rows(items: list, indent: str) -> list[str]:
        if not items:
            return ["[]"]
        body = [f"{indent}  {one(item)}," for item in items]
        body[-1] = body[-1].rstrip(",")
        return ["[", *body, f"{indent}]"]

    lines = ["{"]
    for key in ("format", "created", "static_layer"):
        lines.append(f"  {one(key)}: {one(snapshot[key])},")
    lines.append('  "parts": [')
    for i, part in enumerate(snapshot["parts"]):
        lines.append("    {")
        for key in ("name", "source", "source_version"):
            lines.append(f"      {one(key)}: {one(part[key])},")
        lines.append('      "nodes": {')
        for j, (label, items) in enumerate(part["nodes"].items()):
            head, *rest = rows(items, "        ")
            lines.append(f"        {one(label)}: {head}")
            lines += rest
            lines[-1] += "," if j < len(part["nodes"]) - 1 else ""
        lines.append("      },")
        lines.append('      "rels": [')
        for j, rel in enumerate(part["rels"]):
            meta = {k: rel[k] for k in ("start", "type", "end")}
            head, *rest = rows(rel["rows"], "        ")
            lines.append(f'        {{{one(meta)[1:-1]}, "rows": {head}')
            lines += rest
            lines[-1] += "}" + ("," if j < len(part["rels"]) - 1 else "")
        lines.append("      ]")
        lines.append("    }" + ("," if i < len(snapshot["parts"]) - 1 else ""))
    lines += ["  ]", "}"]
    return "\n".join(lines) + "\n"


def snapshot_parts(snapshot: dict) -> list[Part]:
    """Parts of a snapshot; Alert rows are validated again, like live ones."""
    if snapshot.get("format") != SNAPSHOT_FORMAT:
        raise LoadError(f"not a {SNAPSHOT_FORMAT} snapshot: {snapshot.get('format')!r}")
    parts = []
    by_name = {p["name"]: p for p in snapshot["parts"]}
    for name, (labels, triples) in PARTS.items():
        part = by_name.get(name)
        if part is None:
            raise LoadError(f"the snapshot has no {name} part")
        data = GraphData(replace=True)
        for label in labels:
            rows = part["nodes"].get(label, [])
            if label == "Alert":
                rows = [fields.validate_row(row, data.rejected) for row in rows]
            data.nodes.append(Nodes(label, rows))
        for start, rtype, end in triples:
            [rel] = [
                r
                for r in part["rels"]
                if (r["start"], r["type"], r["end"]) == (start, rtype, end)
            ]
            data.rels.append(Rels(start, rtype, end, [tuple(r) for r in rel["rows"]]))
        parts.append(Part(name, part["source"], part["source_version"], data))
    return parts


# --- load -------------------------------------------------------------------------


def load(writer: GraphWriter, snapshot: Path | None = None) -> list[LoadReport]:
    rule_ids = writer.ids("Rule", rules.SOURCE)
    if not rule_ids:
        raise LoadError("no Wazuh rules in the graph; run `uv run kg load rules` first")
    if snapshot is None:
        parts = lab_parts(rule_ids)
    else:
        parts = snapshot_parts(json.loads(snapshot.read_text()))
    return [
        write_graph(writer, part.name, part.data, part.source, part.source_version)
        for part in parts
    ]
