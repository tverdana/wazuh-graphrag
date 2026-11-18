"""Wazuh rules parser (sample of GET /rules items from the 4.14.9 lab manager)."""

import asyncio
import json
from pathlib import Path

import pytest

from kg.etl import LoadError, attack, rules

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "rules-sample.json"
TECHNIQUES = {"T1110", "T1110.001", "T1021.004", "T1114", "T1078", "T1685"}
INACTIVE = attack.Inactive({"T1562.001": "revoked by T1685"}, {"T1562.001": "T1685"})


@pytest.fixture(scope="module")
def sample() -> dict:
    return json.loads(FIXTURE.read_text())


@pytest.fixture(scope="module")
def data(sample):
    return rules.parse_rules(sample["rules"], TECHNIQUES, INACTIVE)


def rel_pairs(data, rtype: str) -> dict[tuple, dict]:
    [rel_set] = [r for r in data.rels if r.type == rtype]
    return {(a, b): p for a, b, p in rel_set.rows}


def test_one_node_per_rule(data, sample) -> None:
    [node_set] = data.nodes
    assert node_set.label == "Rule"
    assert [row["id"] for row in node_set.rows] == sorted(
        r["id"] for r in sample["rules"]
    )


def test_rule_properties(data) -> None:
    rule = {row["id"]: row for row in data.nodes[0].rows}[5763]
    assert rule["level"] == 10
    assert rule["description"].startswith("sshd: brute force")
    assert rule["groups"] == ["authentication_failures", "syslog", "sshd"]
    assert rule["mitre_ids"] == ["T1110"]
    assert (rule["frequency"], rule["timeframe"]) == (8, 120)
    assert rule["filename"] == "0095-sshd_rules.xml"
    assert rule["status"] == "enabled"


def test_child_of_from_if_sid_and_if_matched_sid(data) -> None:
    assert rel_pairs(data, "CHILD_OF") == {
        (2508, 2507): {"via": ["if_sid"]},
        (2509, 2507): {"via": ["if_sid"]},
        (2509, 2508): {"via": ["if_matched_sid"]},
        (3306, 3301): {"via": ["if_sid"]},  # "3301, 3302": comma and space
        (3306, 3302): {"via": ["if_sid"]},
        (5710, 5700): {"via": ["if_sid"]},
        (5712, 5710): {"via": ["if_matched_sid"]},
        (5760, 5700): {"via": ["if_sid"]},  # "5700,5716": 5716 is not in the sample
        (5763, 5760): {"via": ["if_matched_sid"]},
    }


def test_parents_outside_the_ruleset_and_groups_are_counted(data) -> None:
    # 504->500, 3301->3300, 3302->3300, 5760->5716, 99701->99700, 100001->5716
    assert data.skipped["parent rule not in the ruleset"] == 6
    assert data.skipped["parent is a rule group (kept as a property)"] == 1
    rule = {row["id"]: row for row in data.nodes[0].rows}[10100]
    assert rule["if_group"] == "authentication_success"


def test_detects_only_loaded_techniques(data) -> None:
    assert set(rel_pairs(data, "DETECTS")) == {
        (3301, "T1114"),
        (3302, "T1114"),
        (3306, "T1114"),
        (5710, "T1110.001"),
        (5710, "T1021.004"),
        (5712, "T1110"),
        (5760, "T1110.001"),
        (5760, "T1021.004"),
        (5763, "T1110"),
        (10100, "T1078"),
        (504, "T1685"),
    }


def test_revoked_id_follows_its_replacement(data) -> None:
    detects = rel_pairs(data, "DETECTS")
    assert detects[(504, "T1685")] == {
        "mapped_from": "T1562.001",
        "mapping": "revoked-by",
    }
    assert detects[(5763, "T1110")] == {}
    assert data.remapped == {"T1562.001 -> T1685": [504]}


def test_unresolved_mitre_ids_are_reported_not_invented(data) -> None:
    assert data.unresolved == {"$(threat.software.id)": [99701]}
    assert data.reasons == {"$(threat.software.id)": "not an ATT&CK technique id"}
    targets = {b for _, b, _ in next(r for r in data.rels if r.type == "DETECTS").rows}
    assert targets <= TECHNIQUES


def test_revoked_id_without_a_loaded_replacement_stays_unresolved(sample) -> None:
    data = rules.parse_rules(sample["rules"], TECHNIQUES - {"T1685"}, INACTIVE)
    assert data.unresolved["T1562.001"] == [504]
    assert data.reasons["T1562.001"] == "revoked by T1685"
    assert data.remapped == {}


def test_direct_mapping_wins_over_a_revoked_one() -> None:
    """4.14.9 rule 92219 maps T1574.001 and T1574.002 (revoked by T1574.001)."""
    inactive = attack.Inactive({}, {"T1574.002": "T1574.001"})
    data = rules.parse_rules(
        [{"id": 92219, "level": 12, "mitre": ["T1574.002", "T1574.001"]}],
        {"T1574.001"},
        inactive,
    )
    assert rel_pairs(data, "DETECTS") == {(92219, "T1574.001"): {}}
    assert data.remapped == {"T1574.002 -> T1574.001": [92219]}
    assert data.skipped["revoked id whose replacement is mapped directly"] == 1


def test_rule_naming_itself_as_parent_is_skipped() -> None:
    """4.14.9 rule 91821 has if_sid "91820, 91821"; a self-loop would be a cycle."""
    data = rules.parse_rules(
        [
            {"id": 91820, "level": 0, "details": {}},
            {"id": 91821, "level": 10, "details": {"if_sid": "91820, 91821"}},
        ],
        set(),
    )
    assert rel_pairs(data, "CHILD_OF") == {(91821, 91820): {"via": ["if_sid"]}}
    assert data.skipped == {"rule 91821 names itself in if_sid": 1}


def test_duplicate_rule_ids_are_refused(sample) -> None:
    with pytest.raises(LoadError, match="duplicate rule ids"):
        rules.parse_rules(sample["rules"] * 2, TECHNIQUES)


def test_manager_version(sample) -> None:
    assert rules.manager_version(sample["agent_000"][0]["version"]) == "4.14.9"
    with pytest.raises(LoadError, match="manager version"):
        rules.manager_version("")


class FakeApi:
    """Pages of a 5-rule ruleset, like WazuhApi.items."""

    def __init__(self, total: int = 5) -> None:
        self.calls: list[tuple[str, dict]] = []
        self.total = total

    async def items(self, path: str, **params):
        self.calls.append((path, params))
        if path == "/agents":
            return [{"id": "000", "version": "Wazuh v4.14.9"}], 1
        start, stop = params["offset"], min(params["offset"] + 2, self.total)
        return [{"id": i} for i in range(start, stop)], self.total


def test_fetch_rules_pages_through_the_ruleset() -> None:
    api = FakeApi()
    all_rules, version = asyncio.run(rules.fetch_rules(api))
    assert [r["id"] for r in all_rules] == [0, 1, 2, 3, 4]
    assert version == "4.14.9"
    pages = [p for path, p in api.calls if path == "/rules"]
    assert [p["offset"] for p in pages] == [0, 2, 4]
    assert all(p["sort"] == "+id" and p["limit"] == rules.PAGE for p in pages)


# --- snapshot (kg snapshot rules / kg load rules --offline) ---------------------


class LoadedGraph:
    """Answers the snapshot export queries from parsed rules, as loaded."""

    def __init__(self, data, attack_version: str = "20.1") -> None:
        self.data = data
        self.attack_version = attack_version

    def query(self, cypher: str, params=None) -> list[dict]:
        if "RETURN DISTINCT head(labels(n))" in cypher:
            return [
                {
                    "label": "Technique",
                    "source": attack.SOURCE,
                    "version": self.attack_version,
                }
            ]
        if "-[r:" in cypher:
            rtype = cypher.split("-[r:")[1].split("]")[0]
            [rels] = [r for r in self.data.rels if r.type == rtype]
            rows = sorted(rels.rows, key=lambda r: (r[0], r[1]))
            return [{"a": a, "b": b, "p": p} for a, b, p in rows]
        props = [
            {
                **row,
                "source": rules.SOURCE,
                "source_version": "4.14.9",
                "content_hash": "x",
            }
            for row in self.data.nodes[0].rows
        ]
        return [{"p": {k: v for k, v in p.items() if v is not None}} for p in props]


def test_snapshot_round_trip_keeps_rules_and_edges(data) -> None:
    doc = rules.export_snapshot(LoadedGraph(data))
    text = rules.snapshot.dumps(doc)
    assert "created" not in doc  # the ruleset version names the file
    assert "content_hash" not in text and '"source": "wazuh-api/rules"' in text
    part = rules.snapshot_part(json.loads(text))
    assert (part.source, part.source_version) == (rules.SOURCE, "4.14.9")
    assert not part.data.replace  # static layer: never deletes nodes
    rows = {row["id"]: row for row in part.data.nodes[0].rows}
    assert rows[5763]["frequency"] == 8 and "if_group" not in rows[5763]
    before = {r.type: sorted(r.rows) for r in data.rels}
    after = {r.type: sorted(r.rows) for r in part.data.rels}
    assert after == before
    assert after["DETECTS"]  # mapped_from / mapping survive the round trip
    assert any(p.get("mapping") == "revoked-by" for _, _, p in after["DETECTS"])


def test_snapshot_is_checked(data) -> None:
    doc = rules.export_snapshot(LoadedGraph(data))
    with pytest.raises(LoadError, match="not a wazuh-kg-rules/1 snapshot"):
        rules.snapshot_part({**doc, "format": "wazuh-kg-runtime/1"})
    doc["parts"][0]["nodes"]["Rule"][0]["id"] = "5763"
    with pytest.raises(LoadError, match="integer id/level"):
        rules.snapshot_part(doc)


def test_snapshot_needs_the_attack_version_it_was_exported_against(data) -> None:
    doc = rules.export_snapshot(LoadedGraph(data))
    rules.snapshot.check_static_layer(LoadedGraph(data), doc, Path("rules.json"))
    with pytest.raises(LoadError, match="exported against"):
        rules.snapshot.check_static_layer(
            LoadedGraph(data, attack_version="19.0"), doc, Path("rules.json")
        )


def test_committed_snapshot_is_the_4_14_9_ruleset() -> None:
    doc = json.loads(rules.OFFLINE_SNAPSHOT.read_text())
    part = rules.snapshot_part(doc)
    assert doc["static_layer"] == {
        "Technique": f"{attack.SOURCE} {attack.ATTACK_VERSION}"
    }
    assert part.source_version == "4.14.9"
    [node_set] = part.data.nodes
    assert len(node_set.rows) > 4000
    allowed = {
        "id", "level", "description", "groups", "mitre_ids", "status", "filename",
        "relative_dirname", "if_group", "if_matched_group", "frequency", "timeframe",
    }  # fmt: skip
    assert set().union(*node_set.rows) <= allowed  # structured fields only
