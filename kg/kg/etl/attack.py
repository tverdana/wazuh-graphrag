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
from typing import Any, NamedTuple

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


class Inactive(NamedTuple):
    """ATT&CK techniques that are not Technique nodes."""

    reasons: dict[
        str, str
    ]  # id -> "revoked by T…" (direct target), "revoked", "deprecated"
    replaced_by: dict[
        str, str
    ]  # revoked id -> active technique at the end of revoked-by


def inactive_techniques(bundle: dict) -> Inactive:
    """Why each inactive technique is not a node, and what replaces the revoked ones.

    A revoked object names its replacement in a `revoked-by` relationship; the
    replacement may itself be revoked (T1073 -> T1574.002 -> T1574.001), so the
    chain is followed to an active technique. A chain that ends in a deprecated
    or unknown object has no replacement.
    """
    objects = {o["id"]: o for o in bundle["objects"] if o["type"] == "attack-pattern"}
    ext = {stix_id: external_id(o)[0] for stix_id, o in objects.items()}
    revoked_by = {
        o["source_ref"]: o["target_ref"]
        for o in bundle["objects"]
        if o["type"] == "relationship" and o["relationship_type"] == "revoked-by"
    }
    reasons, replaced_by = {}, {}
    for stix_id, obj in objects.items():
        if not (state := _inactive(obj)):
            continue
        if state == "revoked" and ext.get(revoked_by.get(stix_id)):
            state = f"revoked by {ext[revoked_by[stix_id]]}"
            end, seen = stix_id, set()
            while end in revoked_by and end not in seen:
                seen.add(end)
                end = revoked_by[end]
            if end in objects and not _inactive(objects[end]):
                replaced_by[ext[stix_id]] = ext[end]
        reasons[ext[stix_id]] = state
    return Inactive(reasons, replaced_by)


def cached_inactive_techniques() -> Inactive:
    """inactive_techniques() of the cached bundle; empty if it is not downloaded."""
    bundle = sources.RAW_DIR / PIN.file
    if not bundle.is_file():
        return Inactive({}, {})
    return inactive_techniques(json.loads(bundle.read_bytes()))


def technique_edges(
    source_id: Any,
    mitre_ids: list[str],
    technique_ids: set[str],
    inactive: Inactive,
    data: GraphData,
) -> list[tuple[Any, str, dict]]:
    """Edges from source_id to the techniques its ATT&CK ids name.

    An id that is a Technique node maps directly. A revoked id maps to its
    replacement, with `mapped_from` (the id as the source wrote it) and
    `mapping: "revoked-by"` on the edge, and is listed in data.remapped. A
    direct mapping wins when the source also names the replacement itself.
    Everything else goes into data.unresolved; nothing is invented.
    """
    edges: dict[str, dict] = {}
    ids = list(dict.fromkeys(mitre_ids))
    for mitre_id in ids:
        if mitre_id in technique_ids:
            edges[mitre_id] = {}
    for mitre_id in ids:
        if mitre_id in technique_ids:
            continue
        new = inactive.replaced_by.get(mitre_id)
        if new not in technique_ids:
            data.unresolved.setdefault(mitre_id, []).append(source_id)
            continue
        data.remapped.setdefault(f"{mitre_id} -> {new}", []).append(source_id)
        if new in edges:
            data.skipped["revoked id whose replacement is mapped directly"] += 1
        else:
            edges[new] = {"mapped_from": mitre_id, "mapping": "revoked-by"}
    return [(source_id, technique, props) for technique, props in edges.items()]
