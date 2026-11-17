"""MITRE ATT&CK Enterprise: the STIX 2.1 bundle of mitre-attack/attack-stix-data.

The ATT&CK version is pinned here and the bundle locked by SHA-256 in
kg/data/sources.lock. Loaded: tactics, techniques and sub-techniques,
mitigations, groups, and the relationships between them. Revoked and deprecated
objects are skipped and counted, as the ATT&CK data guide recommends; so are
relationships that touch them or types outside ontology v1 (software, campaigns,
detection strategies). Data model:
https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/USAGE.md
"""

import json
from typing import Any

from kg.etl import GraphData, LoadReport, sources, write_graph
from kg.writer import GraphWriter, Nodes, Rels

ATTACK_VERSION = "20.1"
SOURCE = "mitre-attack/enterprise-attack"
PIN = sources.Pin(
    name="enterprise-attack",
    version=ATTACK_VERSION,
    url=(
        "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
        f"v{ATTACK_VERSION}/enterprise-attack/enterprise-attack-{ATTACK_VERSION}.json"
    ),
    file=f"enterprise-attack-{ATTACK_VERSION}.json",
)
KILL_CHAIN = "mitre-attack"
LABELS = {
    "attack-pattern": "Technique",
    "x-mitre-tactic": "Tactic",
    "course-of-action": "Mitigation",
    "intrusion-set": "ThreatGroup",
}
# STIX relationship (source type, relationship_type, target type) -> ontology triple;
# reverse=True when the ontology direction is target -> source
RELATIONSHIPS = {
    ("attack-pattern", "subtechnique-of", "attack-pattern"): (
        "Technique",
        "SUBTECHNIQUE_OF",
        "Technique",
        False,
    ),
    ("course-of-action", "mitigates", "attack-pattern"): (
        "Technique",
        "MITIGATED_BY",
        "Mitigation",
        True,
    ),
    ("intrusion-set", "uses", "attack-pattern"): (
        "ThreatGroup",
        "USES",
        "Technique",
        False,
    ),
}


def load(writer: GraphWriter) -> LoadReport:
    bundle = json.loads(sources.fetch(PIN).read_bytes())
    return write_graph(writer, "attack", parse_bundle(bundle), SOURCE, ATTACK_VERSION)


def external_id(obj: dict) -> tuple[str, str | None]:
    """(ATT&CK id, url) from the mitre-attack external reference."""
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            return ref["external_id"], ref.get("url")
    raise ValueError(f"{obj['id']} has no mitre-attack external id")


def bundle_version(bundle: dict) -> str | None:
    for obj in bundle["objects"]:
        if obj["type"] == "x-mitre-collection":
            return obj.get("x_mitre_version")
    return None


def _inactive(obj: dict) -> str | None:
    if obj.get("revoked"):
        return "revoked"
    if obj.get("x_mitre_deprecated"):
        return "deprecated"
    return None


def parse_bundle(bundle: dict, version: str = ATTACK_VERSION) -> GraphData:
    found = bundle_version(bundle)
    if found != version:
        raise ValueError(f"bundle is ATT&CK {found}, expected {version}")
    objects: list[dict[str, Any]] = bundle["objects"]
    data = GraphData()

    order: dict[str, int] = {}
    for obj in objects:
        if obj["type"] == "x-mitre-matrix" and not _inactive(obj):
            order.update({ref: i for i, ref in enumerate(obj["tactic_refs"], 1)})

    rows: dict[str, list[dict]] = {label: [] for label in LABELS.values()}
    ids: dict[str, str] = {}  # STIX id -> ATT&CK id of every loaded object
    tactic_by_shortname: dict[str, str] = {}
    techniques: list[dict] = []
    for obj in objects:
        label = LABELS.get(obj["type"])
        if label is None:
            continue
        if state := _inactive(obj):
            data.skipped[f"{obj['type']} {state}"] += 1
            continue
        attack_id, url = external_id(obj)
        row = {
            "id": attack_id,
            "stix_id": obj["id"],
            "name": obj["name"],
            "description": obj.get("description"),
            "url": url,
        }
        if label == "Technique":
            row["platforms"] = obj.get("x_mitre_platforms", [])
            row["is_subtechnique"] = bool(obj.get("x_mitre_is_subtechnique"))
            techniques.append(obj)
        elif label == "Tactic":
            row["shortname"] = obj["x_mitre_shortname"]
            row["matrix_order"] = order.get(obj["id"])
            tactic_by_shortname[obj["x_mitre_shortname"]] = attack_id
        elif label == "ThreatGroup":
            row["aliases"] = obj.get("aliases", [])
        rows[label].append(row)
        ids[obj["id"]] = attack_id
    data.nodes = [Nodes(label, label_rows) for label, label_rows in rows.items()]

    in_tactic = []
    for obj in techniques:
        for phase in obj.get("kill_chain_phases", []):
            if phase["kill_chain_name"] != KILL_CHAIN:
                continue
            if tactic := tactic_by_shortname.get(phase["phase_name"]):
                in_tactic.append((ids[obj["id"]], tactic, {}))
            else:
                data.skipped["kill chain phase without a tactic"] += 1
    data.rels.append(Rels("Technique", "IN_TACTIC", "Tactic", in_tactic))

    rels: dict[tuple, dict[tuple, dict]] = {t[:3]: {} for t in RELATIONSHIPS.values()}
    for obj in objects:
        if obj["type"] != "relationship":
            continue
        kind = (
            obj["source_ref"].split("--")[0],
            obj["relationship_type"],
            obj["target_ref"].split("--")[0],
        )
        if kind not in RELATIONSHIPS:
            data.skipped[f"relationship {' '.join(kind)} (not in ontology v1)"] += 1
            continue
        if state := _inactive(obj):
            data.skipped[f"relationship {state}"] += 1
            continue
        if obj["source_ref"] not in ids or obj["target_ref"] not in ids:
            data.skipped[f"relationship {kind[1]} to a revoked/deprecated object"] += 1
            continue
        *triple, reverse = RELATIONSHIPS[kind]
        a, b = ids[obj["source_ref"]], ids[obj["target_ref"]]
        pair = (b, a) if reverse else (a, b)
        if pair in rels[tuple(triple)]:
            data.skipped[f"relationship {kind[1]} duplicate"] += 1
            continue
        props = (
            {"description": obj.get("description")}
            if kind[1] != "subtechnique-of"
            else {}
        )
        rels[tuple(triple)][pair] = props
    data.rels += [
        Rels(*triple, [(a, b, p) for (a, b), p in pairs.items()])
        for triple, pairs in rels.items()
    ]
    return data


def inactive_techniques(bundle: dict) -> dict[str, str]:
    """ATT&CK id -> why it is not a Technique node ("revoked by T…", "deprecated")."""
    ext = {
        o["id"]: external_id(o)[0]
        for o in bundle["objects"]
        if o["type"] == "attack-pattern"
    }
    revoked_by = {
        o["source_ref"]: ext.get(o["target_ref"])
        for o in bundle["objects"]
        if o["type"] == "relationship" and o["relationship_type"] == "revoked-by"
    }
    reasons = {}
    for obj in bundle["objects"]:
        if obj["type"] != "attack-pattern" or not (state := _inactive(obj)):
            continue
        if state == "revoked" and revoked_by.get(obj["id"]):
            state = f"revoked by {revoked_by[obj['id']]}"
        reasons[ext[obj["id"]]] = state
    return reasons


def cached_inactive_techniques() -> dict[str, str]:
    """inactive_techniques() of the cached bundle; {} if it is not downloaded."""
    bundle = sources.RAW_DIR / PIN.file
    if not bundle.is_file():
        return {}
    return inactive_techniques(json.loads(bundle.read_bytes()))
