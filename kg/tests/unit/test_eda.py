"""kg analysis eda: dataset statistics, the generated page and the EDA figures."""

import json
from pathlib import Path

import pytest
from wazuh_mcp.knowledge import Concept

from kg import cli
from kg.analysis import HEIGHT, WIDTH, eda
from kg.corpus import Card

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def alert(aid: str, ts: str, level: int, decoder: str) -> dict:
    return {
        "id": aid,
        "timestamp": ts,
        "level": level,
        "decoder": decoder,
        "agent_id": "001",
    }


def rel(start: str, rtype: str, end: str, rows: list) -> dict:
    return {"start": start, "type": rtype, "end": end, "rows": rows}


@pytest.fixture(scope="module")
def inputs() -> dict:
    rules_doc = {
        "format": "wazuh-kg-rules/1",
        "parts": [
            {
                "name": "rules",
                "source": "wazuh-api/rules",
                "source_version": "4.14.9",
                "nodes": {
                    "Rule": [
                        {"id": 5710, "level": 5, "description": "sshd: login"},
                        {
                            "id": 19007,
                            "level": 7,
                            "description": "$(sca.policy): $(sca.check.title)",
                        },
                        {"id": 40112, "level": 12, "description": "Fail then success."},
                    ]
                },
                "rels": [
                    rel("Rule", "CHILD_OF", "Rule", [[40112, 5710, {"via": []}]]),
                    rel(
                        "Rule",
                        "DETECTS",
                        "Technique",
                        [
                            [5710, "T1110.001", {}],
                            [40112, "T1110", {}],
                            [
                                40112,
                                "T1078",
                                {"mapped_from": "T1078.009", "mapping": "revoked-by"},
                            ],
                        ],
                    ),
                ],
            }
        ],
    }
    alerts = [
        alert("a1", "2026-10-25T01:00:00.000Z", 5, "sshd"),
        alert("a2", "2026-10-25T02:00:00.000Z", 7, "sca"),
        alert("a3", "2026-11-18T03:00:00.000Z", 7, "sca"),
        alert("a4", "2026-11-18T04:00:00.000Z", 12, "sshd"),
    ]
    runtime_doc = {
        "format": "wazuh-kg-runtime/1",
        "created": "2026-11-18T05:00:00Z",
        "parts": [
            {
                "name": "inventory",
                "source": "inventory/asset_agent",
                "source_version": "2026-11-18",
                "nodes": {
                    "Team": [{"id": "Web team"}],
                    "Host": [
                        {
                            "id": "web",
                            "criticality": "high",
                            "role": "nginx",
                            "should_be_monitored": True,
                        },
                        {
                            "id": "kiosk",
                            "criticality": "low",
                            "should_be_monitored": False,
                        },
                    ],
                },
                "rels": [rel("Host", "OWNED_BY", "Team", [["web", "Web team", {}]])],
            },
            {
                "name": "agents",
                "source": "wazuh-api/agents",
                "source_version": "4.14.9",
                "nodes": {"Agent": [{"id": "001", "status": "active"}]},
                "rels": [rel("Host", "RUNS_AGENT", "Agent", [["web", "001", {}]])],
            },
            {
                "name": "alerts",
                "source": "wazuh-indexer/wazuh-alerts",
                "source_version": "4.14.9",
                "nodes": {"Alert": alerts},
                "rels": [
                    rel(
                        "Alert",
                        "RAISED_ON",
                        "Host",
                        [[a["id"], "web", {}] for a in alerts],
                    ),
                    rel(
                        "Alert",
                        "TRIGGERED_BY",
                        "Rule",
                        [
                            ["a1", 5710, {}],
                            ["a2", 19007, {}],
                            ["a3", 19007, {}],
                            ["a4", 40112, {}],
                        ],
                    ),
                ],
            },
        ],
    }
    concept = Concept(
        "runbooks/ssh",
        "knowledge/runbooks/ssh.md",
        {
            "type": "runbook",
            "title": "SSH",
            "wazuh_rules": [5710],
            "mitre_techniques": ["T1110"],
        },
        "",
    )
    return {
        "bundle": json.loads((FIXTURES / "attack-mini.json").read_text()),
        "rules_doc": rules_doc,
        "runtime_doc": runtime_doc,
        "concepts": [concept],
        "cards": [Card("host/web", "host", ["Host:web", "Team:Web team"], "web")],
        "scenarios": 2,
    }


@pytest.fixture(scope="module")
def stats(inputs) -> dict:
    return eda.collect(**inputs)


def test_counts_per_layer_and_totals(stats):
    layers = {layer["key"]: layer for layer in stats["layers"]}
    assert layers["rules"]["nodes"] == {"Rule": 3}
    assert layers["rules"]["remapped"] == {"T1078.009 -> T1078": [40112]}
    assert layers["runbooks"]["rels"] == {
        "(Runbook)-[:COVERS]->(Rule)": 1,
        "(Runbook)-[:COVERS]->(Technique)": 1,
    }
    assert layers["cards"]["rels"] == {
        "(Card)-[:DESCRIBES]->(Host)": 1,
        "(Card)-[:DESCRIBES]->(Team)": 1,
    }
    assert stats["nodes"]["Alert"] == 4 and stats["nodes"]["Card"] == 1
    assert stats["rels"]["(Alert)-[:TRIGGERED_BY]->(Rule)"] == 4
    assert stats["revalidated_rejected"] == 0


def test_alert_statistics(stats):
    web, kiosk = sorted(stats["hosts"], key=lambda h: h["id"], reverse=True)
    assert web["categories"] == {"ssh": 2, "config": 2} and web["agent"] == "active"
    assert kiosk["alerts"] == 0 and kiosk["agent"] is None and not kiosk["monitored"]
    assert stats["days"] == {
        "2026-10-25": {"ssh": 1, "config": 1},
        "2026-11-18": {"config": 1, "ssh": 1},
    }
    assert stats["levels"] == {5: 1, 7: 2, 12: 1}
    assert stats["level_categories"] == {
        5: {"ssh": 1},
        7: {"config": 2},
        12: {"ssh": 1},
    }
    assert [r["id"] for r in stats["rules"]] == [19007, 5710, 40112]  # alerts, then id
    assert stats["rules"][1]["runbooks"] == ["runbooks/ssh"]
    techniques = {t["id"]: t for t in stats["techniques"]}
    # a4 maps to two techniques and counts once for each
    assert techniques["T1110"]["alerts"] == 1 and techniques["T1078"]["alerts"] == 1
    assert techniques["T1110.001"]["tactics"] == ["Credential Access"]


def test_summary(stats):
    s = eda.summary(stats)
    assert (s["alerts"], s["days"], s["rules"], s["high"]) == (4, 2, 3, 1)
    assert (s["sca_pct"], s["high_pct"], s["hosts_with_alerts"]) == (
        "50 %",
        "25.0 %",
        1,
    )


def test_page_is_generated_from_the_numbers(stats):
    page = eda.render(stats)
    assert page == eda.render(stats)
    assert "**4 alerts** raised on 1 of 2 hosts over 2 days by 3 distinct rules" in page
    assert "| 19007 | 7 | SCA check result | `sca` | 2 |" in page
    assert "T1078.009 -> T1078: 1 rule)" in page
    assert "the 2 scenarios of" in page
    assert "Level 10 and above: **1 alerts (25.0 %)**" in page


def test_figures_are_slides_and_deterministic(stats, tmp_path):
    from PIL import Image

    first = eda.figures(stats, tmp_path / "a")
    second = eda.figures(stats, tmp_path / "b")
    assert [p.name for p in first] == ["eda.png", *[f"{p}.png" for p in eda.PANELS]]
    for a, b in zip(first, second, strict=True):
        assert a.read_bytes() == b.read_bytes()
        with Image.open(a) as image:
            assert image.size == (WIDTH, HEIGHT)


def test_cli_writes_page_and_figures(monkeypatch, tmp_path, inputs, capsys):
    monkeypatch.setattr(eda, "load_inputs", lambda: inputs)
    doc = tmp_path / "dataset.md"
    assert (
        cli.main(
            ["analysis", "eda", "--doc", str(doc), "--figures", str(tmp_path / "fig")]
        )
        == 0
    )
    assert doc.read_text().startswith("# The dataset")
    assert "4 alerts on 1 hosts" in capsys.readouterr().out
