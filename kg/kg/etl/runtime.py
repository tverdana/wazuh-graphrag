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
from pathlib import Path
from typing import Any

from wazuh_mcp.clients import WazuhApi, WazuhIndexer
from wazuh_mcp.settings import load_settings

from kg.etl import (
    GraphData,
    LoadError,
    LoadReport,
    fields,
    rules,
    snapshot,
    write_graph,
)
from kg.etl.snapshot import Part
from kg.writer import GraphWriter, Nodes, Rels

ROOT = Path(__file__).resolve().parents[3]
DEFAULT_INVENTORY = ROOT / "asset_agent" / "asset_agent" / "inventory.json"
SNAPSHOT_DIR = snapshot.SNAPSHOT_DIR
SNAPSHOT_FORMAT = "wazuh-kg-runtime/1"
# The benchmark's frozen state (D12); `kg load runtime --offline` loads it
BENCHMARK_SNAPSHOT = SNAPSHOT_DIR / "runtime-2026-11-18.json"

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

STATIC_SOURCES_QUERY = snapshot.static_query(("Rule", "Technique"))
dumps = snapshot.dumps


def export_snapshot(graph) -> dict:
    """The runtime layer as it is in the graph: nodes and relationships per part."""
    return snapshot.export(graph, SNAPSHOT_FORMAT, PARTS, ("Rule", "Technique"))


def snapshot_parts(doc: dict) -> list[Part]:
    """Parts of a snapshot; Alert rows are validated again, like live ones."""
    return snapshot.read_parts(
        doc,
        SNAPSHOT_FORMAT,
        PARTS,
        replace=True,
        validate={"Alert": fields.validate_row},
    )


# --- load -------------------------------------------------------------------------


def load(writer: GraphWriter, path: Path | None = None) -> list[LoadReport]:
    rule_ids = writer.ids("Rule", rules.SOURCE)
    if not rule_ids:
        raise LoadError("no Wazuh rules in the graph; run `uv run kg load rules` first")
    if path is None:
        parts = lab_parts(rule_ids)
    else:
        doc = json.loads(path.read_text())
        parts = snapshot_parts(doc)
        snapshot.check_static_layer(writer, doc, path)
    return [
        write_graph(writer, part.name, part.data, part.source, part.source_version)
        for part in parts
    ]
