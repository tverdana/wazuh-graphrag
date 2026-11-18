"""ATT&CK STIX parser and the pinned bundle download (trimmed 20.1 bundle fixture)."""

import json
from pathlib import Path

import pytest

from kg.etl import attack, sources

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "attack-mini.json"


@pytest.fixture(scope="module")
def bundle() -> dict:
    return json.loads(FIXTURE.read_text())


@pytest.fixture(scope="module")
def data(bundle):
    return attack.parse_bundle(bundle, version="20.1")


def nodes(data, label: str) -> dict[str, dict]:
    [node_set] = [n for n in data.nodes if n.label == label]
    return {row["id"]: row for row in node_set.rows}


def rels(data, rtype: str) -> dict[tuple, dict]:
    [rel_set] = [r for r in data.rels if r.type == rtype]
    return {(a, b): p for a, b, p in rel_set.rows}


def test_loads_active_objects_only(data) -> None:
    assert set(nodes(data, "Technique")) == {
        "T1110",
        "T1110.001",
        "T1078",
        "T1690",
        "T1574",
    }
    assert set(nodes(data, "Tactic")) == {"TA0001", "TA0003", "TA0006"}
    assert set(nodes(data, "Mitigation")) == {"M1032"}
    assert set(nodes(data, "ThreatGroup")) == {"G0082"}


def test_counts_skipped_objects_and_relationships(data) -> None:
    assert data.skipped == {
        "attack-pattern revoked": 2,
        "attack-pattern deprecated": 1,
        "course-of-action deprecated": 1,
        "intrusion-set revoked": 1,
        "relationship subtechnique-of to a revoked/deprecated object": 1,
        "relationship attack-pattern revoked-by attack-pattern (not in ontology v1)": 1,
        "relationship malware uses attack-pattern (not in ontology v1)": 1,
        "relationship x-mitre-detection-strategy detects attack-pattern (not in ontology v1)": 1,
        # T1078, T1574, T1690 have phases whose tactics the fixture leaves out
        "kill chain phase without a tactic": 5,
    }


def test_technique_properties(data) -> None:
    t1110 = nodes(data, "Technique")["T1110"]
    assert t1110["name"] == "Brute Force"
    assert t1110["url"] == "https://attack.mitre.org/techniques/T1110"
    assert t1110["stix_id"].startswith("attack-pattern--")
    assert "Linux" in t1110["platforms"]
    assert t1110["is_subtechnique"] is False
    assert t1110["description"].startswith("Adversaries may use brute force")
    assert nodes(data, "Technique")["T1110.001"]["is_subtechnique"] is True


def test_tactics_from_kill_chain_phases(data) -> None:
    tactic = nodes(data, "Tactic")["TA0006"]
    assert (tactic["name"], tactic["shortname"]) == (
        "Credential Access",
        "credential-access",
    )
    assert tactic["matrix_order"] == 3  # position in the (trimmed) matrix
    assert set(rels(data, "IN_TACTIC")) == {
        ("T1110", "TA0006"),
        ("T1110.001", "TA0006"),
        ("T1078", "TA0001"),
        ("T1078", "TA0003"),
    }


def test_relationships(data) -> None:
    assert set(rels(data, "SUBTECHNIQUE_OF")) == {("T1110.001", "T1110")}
    # STIX mitigation -mitigates-> technique becomes technique -MITIGATED_BY-> mitigation
    mitigated = rels(data, "MITIGATED_BY")
    assert set(mitigated) == {
        ("T1110", "M1032"),
        ("T1110.001", "M1032"),
        ("T1078", "M1032"),
    }
    assert all(p["description"] for p in mitigated.values())
    uses = rels(data, "USES")
    assert set(uses) == {("G0082", "T1110"), ("G0082", "T1690")}
    assert all(p["description"] for p in uses.values())


def test_group_aliases(data) -> None:
    group = nodes(data, "ThreatGroup")["G0082"]
    assert group["name"] == "APT38"
    assert "APT38" in group["aliases"]


def test_version_must_match_the_pin(bundle) -> None:
    with pytest.raises(ValueError, match=r"bundle is ATT&CK 20\.1, expected 19\.2"):
        attack.parse_bundle(bundle, version="19.2")


def test_inactive_techniques_name_the_replacement(bundle) -> None:
    inactive = attack.inactive_techniques(bundle)
    assert inactive.reasons == {
        "T1562.003": "revoked by T1690",
        "T1574.002": "revoked",  # its revoked-by relationship is not in the fixture
        "T1153": "deprecated",
    }
    assert inactive.replaced_by == {"T1562.003": "T1690"}


def _technique(stix: str, attack_id: str, **flags) -> dict:
    ref = {"source_name": "mitre-attack", "external_id": attack_id}
    return {"type": "attack-pattern", "id": stix, "external_references": [ref], **flags}


def _revoked_by(source: str, target: str) -> dict:
    return {
        "type": "relationship",
        "relationship_type": "revoked-by",
        "source_ref": source,
        "target_ref": target,
    }


def test_revoked_by_chains_end_at_an_active_technique() -> None:
    """ATT&CK 20.1: T1073 -> T1574.002 (revoked) -> T1574.001."""
    bundle = {
        "objects": [
            _technique("attack-pattern--a", "T1073", revoked=True),
            _technique("attack-pattern--b", "T1574.002", revoked=True),
            _technique("attack-pattern--c", "T1574.001"),
            _technique("attack-pattern--d", "T9001", revoked=True),
            _technique("attack-pattern--e", "T9002", x_mitre_deprecated=True),
            _revoked_by("attack-pattern--a", "attack-pattern--b"),
            _revoked_by("attack-pattern--b", "attack-pattern--c"),
            _revoked_by("attack-pattern--d", "attack-pattern--e"),
        ]
    }
    inactive = attack.inactive_techniques(bundle)
    assert inactive.reasons["T1073"] == "revoked by T1574.002"
    assert inactive.replaced_by == {"T1073": "T1574.001", "T1574.002": "T1574.001"}
    # a chain that ends in a deprecated technique has no replacement
    assert inactive.reasons["T9001"] == "revoked by T9002"


def test_pin_is_a_tagged_release() -> None:
    assert attack.PIN.version == attack.ATTACK_VERSION
    assert f"/v{attack.ATTACK_VERSION}/" in attack.PIN.url
    assert attack.PIN.url.endswith(attack.PIN.file)


# --- pinned download -------------------------------------------------------------

PIN = sources.Pin(
    "demo", "1.0", "https://example.invalid/demo-1.0.json", "demo-1.0.json"
)


def fake_get(content: bytes, calls: list):
    def get(url: str, dest: Path) -> None:
        calls.append(url)
        dest.write_bytes(content)

    return get


def test_first_fetch_downloads_and_records_the_lock(tmp_path) -> None:
    calls: list = []
    lock = tmp_path / "sources.lock"
    path = sources.fetch(PIN, tmp_path / "raw", lock, fake_get(b"v1", calls))
    assert path.read_bytes() == b"v1"
    entry = json.loads(lock.read_text())["demo"]
    assert entry["version"] == "1.0"
    assert entry["sha256"] == sources.sha256_file(path)
    assert entry["bytes"] == 2
    # cached and verified: no second download, lock unchanged
    before = lock.read_text()
    sources.fetch(PIN, tmp_path / "raw", lock, fake_get(b"v1", calls))
    assert calls == [PIN.url]
    assert lock.read_text() == before


def test_cached_file_with_another_hash_is_refused(tmp_path) -> None:
    lock = tmp_path / "sources.lock"
    path = sources.fetch(PIN, tmp_path / "raw", lock, fake_get(b"v1", []))
    path.write_bytes(b"tampered")
    with pytest.raises(sources.SourceError, match="delete the file and load again"):
        sources.fetch(PIN, tmp_path / "raw", lock, fake_get(b"v1", []))


def test_download_with_another_hash_is_refused_and_removed(tmp_path) -> None:
    lock = tmp_path / "sources.lock"
    path = sources.fetch(PIN, tmp_path / "raw", lock, fake_get(b"v1", []))
    path.unlink()
    with pytest.raises(sources.SourceError, match=r"sources\.lock expects"):
        sources.fetch(PIN, tmp_path / "raw", lock, fake_get(b"changed upstream", []))
    assert list((tmp_path / "raw").iterdir()) == []


def test_new_pinned_version_is_recorded(tmp_path) -> None:
    lock = tmp_path / "sources.lock"
    sources.fetch(PIN, tmp_path / "raw", lock, fake_get(b"v1", []))
    pin2 = sources.Pin(
        "demo", "2.0", "https://example.invalid/demo-2.0.json", "demo-2.0.json"
    )
    sources.fetch(pin2, tmp_path / "raw", lock, fake_get(b"v2", []))
    assert json.loads(lock.read_text())["demo"]["version"] == "2.0"
