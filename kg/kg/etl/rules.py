"""Wazuh ruleset of the lab manager, read from the server API (GET /rules).

Uses wazuh_mcp's client and settings, so the same guarantees hold as for the
MCP server: the read-only identity from lab/readonly.env (never lab/admin.env),
the lab-only host guard and the GET-only path allowlist. GET /rules needs
rules:read; `details` is the rule definition and pages default to 500 items
(https://github.com/wazuh/wazuh/blob/v4.14.9/api/api/spec/spec.yaml).

Parents, per the rule syntax
(https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html):
- if_sid: "a list of rule IDs separated by commas or spaces" -> CHILD_OF
- if_matched_sid: one rule id that must have matched within `timeframe` -> CHILD_OF
- if_group / if_matched_group name a rule group, not a rule -> kept as properties
MITRE ids become DETECTS edges only when that Technique is in the graph; the
others are reported as unresolved, with the reason from the ATT&CK bundle.
"""

import asyncio
import json
import re

from wazuh_mcp.clients import WazuhApi
from wazuh_mcp.settings import load_settings

from kg.etl import GraphData, LoadError, LoadReport, attack, sources, write_graph
from kg.writer import GraphWriter, Nodes, Rels

SOURCE = "wazuh-api/rules"
PAGE = 500  # API default page size and the recommended maximum
PARENT_OPTIONS = ("if_sid", "if_matched_sid")
TECHNIQUE_ID = re.compile(r"^T\d{4}(\.\d{3})?$")


def load(writer: GraphWriter) -> LoadReport:
    techniques = writer.ids("Technique", attack.SOURCE)
    if not techniques:
        raise LoadError(
            "no ATT&CK techniques in the graph; run `uv run kg load attack`"
        )
    rules, version = asyncio.run(_fetch())
    data = parse_rules(rules, techniques, _inactive_techniques())
    return write_graph(writer, "rules", data, SOURCE, version)


async def _fetch() -> tuple[list[dict], str]:
    api = WazuhApi(load_settings())
    try:
        return await fetch_rules(api)
    finally:
        await api.aclose()


async def fetch_rules(api: WazuhApi) -> tuple[list[dict], str]:
    """All rules (paged, sorted by id) and the manager's Wazuh version."""
    rules: list[dict] = []
    while True:
        items, total = await api.items(
            "/rules", limit=PAGE, offset=len(rules), sort="+id"
        )
        rules += items
        if not items or len(rules) >= total:
            break
    if len(rules) != total:
        raise LoadError(f"GET /rules returned {len(rules)} of {total} rules")
    # agent 000 is the manager itself; the read-only role may read /agents
    manager, _ = await api.items("/agents", agents_list="000", select="version")
    return rules, manager_version(manager[0]["version"] if manager else "")


def manager_version(text: str) -> str:
    """'Wazuh v4.14.9' -> '4.14.9'."""
    match = re.search(r"\d+\.\d+\.\d+", text or "")
    if not match:
        raise LoadError(f"cannot read the Wazuh manager version from {text!r}")
    return match.group(0)


def _inactive_techniques() -> dict[str, str]:
    """Why a MITRE id is not a Technique, from the cached bundle (no download)."""
    bundle = sources.RAW_DIR / attack.PIN.file
    if not bundle.is_file():
        return {}
    return attack.inactive_techniques(json.loads(bundle.read_bytes()))


def _int(value) -> int | None:
    return int(value) if str(value or "").isdigit() else None


def parse_rules(
    rules: list[dict], technique_ids: set[str], inactive: dict[str, str] | None = None
) -> GraphData:
    data = GraphData()
    rule_ids = {rule["id"] for rule in rules}
    if len(rule_ids) != len(rules):
        raise LoadError("GET /rules returned duplicate rule ids")
    rows, child_of, detects = [], [], []
    for rule in sorted(rules, key=lambda r: r["id"]):
        rid, details = rule["id"], rule.get("details") or {}
        rows.append(
            {
                "id": rid,
                "level": rule["level"],
                "description": rule.get("description"),
                "groups": rule.get("groups", []),
                "mitre_ids": rule.get("mitre", []),
                "status": rule.get("status"),
                "filename": rule.get("filename"),
                "relative_dirname": rule.get("relative_dirname"),
                "if_group": details.get("if_group"),
                "if_matched_group": details.get("if_matched_group"),
                "frequency": _int(details.get("frequency")),
                "timeframe": _int(details.get("timeframe")),
            }
        )

        parents: dict[int, list[str]] = {}
        for option in PARENT_OPTIONS:
            for token in re.split(r"[,\s]+", str(details.get(option, "")).strip()):
                if not token:
                    continue
                if not token.isdigit():
                    data.skipped[f"{option} value that is not a rule id"] += 1
                elif int(token) == rid:  # 91821 lists itself in 4.14.9
                    data.skipped[f"rule {rid} names itself in {option}"] += 1
                elif int(token) not in rule_ids:
                    data.skipped["parent rule not in the ruleset"] += 1
                else:
                    parents.setdefault(int(token), []).append(option)
        child_of += [(rid, parent, {"via": via}) for parent, via in parents.items()]
        if details.get("if_group") or details.get("if_matched_group"):
            data.skipped["parent is a rule group (kept as a property)"] += 1

        for mitre_id in dict.fromkeys(rule.get("mitre", [])):
            if mitre_id in technique_ids:
                detects.append((rid, mitre_id, {}))
            else:
                data.unresolved.setdefault(mitre_id, []).append(rid)

    for mitre_id in data.unresolved:
        if not TECHNIQUE_ID.match(mitre_id):
            data.reasons[mitre_id] = "not an ATT&CK technique id"
        else:
            data.reasons[mitre_id] = (inactive or {}).get(mitre_id, "not in ATT&CK")
    data.nodes = [Nodes("Rule", rows)]
    data.rels = [
        Rels("Rule", "CHILD_OF", "Rule", child_of),
        Rels("Rule", "DETECTS", "Technique", detects),
    ]
    return data
