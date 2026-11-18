"""OKF runbooks -> Runbook nodes and COVERS edges (small bundle + the real one)."""

import re
from pathlib import Path

import pytest
from wazuh_mcp.knowledge import load_bundle

from kg.etl import LoadError, attack, runbooks

REAL_BUNDLE = Path(__file__).resolve().parents[3] / "knowledge"
INACTIVE = attack.Inactive({"T1562.001": "revoked by T1685"}, {"T1562.001": "T1685"})

SSH = """---
type: Runbook
title: SSH brute force
description: Respond to sshd brute force.
tags: [runbook, ssh]
wazuh_rules: [5712, 5763, 99999]
mitre_techniques: [T1110, T1562.001]
status: stable
---

# Steps
"""
ADR = """---
type: Architecture Decision Record
title: Read-only assistant
wazuh_rules: [5712]
---

# Decision
"""


def bundle(tmp_path: Path, files: dict[str, str]) -> list:
    for rel, text in files.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text)
    return [c for c in load_bundle(tmp_path) if runbooks.is_runbook(c)]


def test_runbook_nodes_and_covers_edges(tmp_path) -> None:
    concepts = bundle(
        tmp_path, {"runbooks/ssh-bruteforce.md": SSH, "decisions/adr-1.md": ADR}
    )
    data = runbooks.parse_runbooks(concepts, {5712, 5763}, {"T1110"}, INACTIVE)
    [node] = data.nodes[0].rows
    assert node["id"] == "runbooks/ssh-bruteforce"
    assert node["path"] == f"{tmp_path.name}/runbooks/ssh-bruteforce.md"
    assert (node["title"], node["status"], node["trust"]) == (
        "SSH brute force",
        "stable",
        "unverified",
    )
    covers_rule, covers_technique = data.rels
    assert (covers_rule.end, covers_technique.end) == ("Rule", "Technique")
    assert [(a, b) for a, b, _ in covers_rule.rows] == [
        ("runbooks/ssh-bruteforce", 5712),
        ("runbooks/ssh-bruteforce", 5763),
    ]
    assert [(a, b) for a, b, _ in covers_technique.rows] == [
        ("runbooks/ssh-bruteforce", "T1110")
    ]
    assert data.unresolved == {
        "rule 99999": ["runbooks/ssh-bruteforce"],
        "T1562.001": ["runbooks/ssh-bruteforce"],
    }
    assert data.reasons == {
        "rule 99999": "not in the Wazuh ruleset",
        "T1562.001": "revoked by T1685",
    }


def test_revoked_technique_follows_its_replacement(tmp_path) -> None:
    concepts = bundle(tmp_path, {"runbooks/ssh-bruteforce.md": SSH})
    data = runbooks.parse_runbooks(concepts, set(), {"T1110", "T1685"}, INACTIVE)
    covers_technique = data.rels[1]
    assert covers_technique.rows == [
        ("runbooks/ssh-bruteforce", "T1110", {}),
        (
            "runbooks/ssh-bruteforce",
            "T1685",
            {"mapped_from": "T1562.001", "mapping": "revoked-by"},
        ),
    ]
    assert data.remapped == {"T1562.001 -> T1685": ["runbooks/ssh-bruteforce"]}
    assert "T1562.001" not in data.unresolved


def test_malformed_metadata_is_refused(tmp_path) -> None:
    text = SSH.replace("wazuh_rules: [5712, 5763, 99999]", "wazuh_rules: 5712")
    concepts = bundle(tmp_path, {"runbooks/x.md": text})
    with pytest.raises(LoadError, match="`wazuh_rules` must be a list of int"):
        runbooks.parse_runbooks(concepts, set(), set())


def test_bundle_version_follows_content(tmp_path) -> None:
    before = runbooks.bundle_version(bundle(tmp_path, {"runbooks/a.md": SSH}))
    assert re.fullmatch(r"sha256:[0-9a-f]{12}", before)
    assert runbooks.bundle_version(bundle(tmp_path, {"runbooks/a.md": SSH})) == before
    after = runbooks.bundle_version(bundle(tmp_path, {"runbooks/a.md": SSH + "more\n"}))
    assert after != before


def test_real_runbooks_carry_explicit_metadata() -> None:
    concepts = [c for c in load_bundle(REAL_BUNDLE) if runbooks.is_runbook(c)]
    assert len(concepts) == 5
    for concept in concepts:
        meta = concept.frontmatter
        assert isinstance(meta.get("wazuh_rules"), list), concept.id
        assert isinstance(meta.get("mitre_techniques"), list), concept.id
        cited = concept.body + str(
            {k: v for k, v in meta.items() if k != "mitre_techniques"}
        )
        for technique in meta["mitre_techniques"]:
            assert re.fullmatch(r"T\d{4}(\.\d{3})?", technique), concept.id
            # the metadata only restates what the runbook already cites
            assert technique in cited, (concept.id, technique)
