"""Text corpus: cards built from a small hand-made view of the graph (no Neo4j)."""

import json

import pytest

from kg import corpus


def alert(host, rule, ts, **fields):
    return {"host": host, "rule": rule, "timestamp": ts, **fields}


@pytest.fixture
def view() -> corpus.View:
    return corpus.View(
        teams=[
            {"id": "Database team", "contact": "dba@lab.example"},
            {"id": "Infrastructure team", "contact": "infra@lab.example"},
        ],
        hosts=[
            {
                "id": "lab-db-01",
                "role": "PostgreSQL primary",
                "criticality": "high",
                "should_be_monitored": True,
                "team": "Database team",
                "agent": {
                    "id": "002",
                    "name": "lab-db-01",
                    "status": "disconnected",
                    "os": "Amazon Linux 2023",
                    "version": "4.14.9",
                    "last_keep_alive": "2026-11-18T05:33:42+00:00",
                },
            },
            {
                "id": "lab-backup-01",
                "role": "backup server",
                "criticality": "medium",
                "should_be_monitored": True,
                "team": "Infrastructure team",
                "agent": None,
            },
        ],
        agents=[
            {
                "id": "002",
                "name": "lab-db-01",
                "status": "disconnected",
                "host": "lab-db-01",
            },
            {"id": "009", "name": "stray", "status": "active", "host": None},
        ],
        alerts=[
            alert(
                "lab-db-01",
                5710,
                "2026-11-18T05:00:01.000Z",
                srcip="203.0.113.45",
                srcuser="guest",
            ),
            alert("lab-db-01", 5710, "2026-11-18T05:00:02.000Z", srcip="203.0.113.45"),
            alert("lab-db-01", 5712, "2026-11-18T05:00:03.000Z", srcip="203.0.113.45"),
            alert("lab-db-01", 506, "2026-11-17T23:59:59.000Z", dstuser="root"),
        ],
        rules=[
            {
                "id": 500,
                "level": 0,
                "description": "Grouping of wazuh rules.",
                "groups": ["ossec"],
                "filename": "0015-ossec_rules.xml",
                "version": "4.14.9",
            },
            {
                "id": 506,
                "level": 3,
                "description": "Wazuh agent stopped.",
                "groups": ["ossec"],
                "filename": "0015-ossec_rules.xml",
                "version": "4.14.9",
            },
            {
                "id": 5710,
                "level": 5,
                "description": "sshd: Attempt to login using a non-existent user",
                "groups": ["sshd"],
                "filename": "0095-sshd_rules.xml",
                "version": "4.14.9",
            },
            {
                "id": 5712,
                "level": 10,
                "description": "sshd: brute force.",
                "groups": ["sshd"],
                "filename": "0095-sshd_rules.xml",
                "frequency": 8,
                "timeframe": 120,
                "version": "4.14.9",
            },
        ],
        child_of=[
            {"child": 506, "parent": 500, "via": ["if_sid"]},
            {"child": 5712, "parent": 5710, "via": ["if_matched_sid"]},
        ],
        detects=[
            {"rule": 506, "technique": "T1685", "mapped_from": "T1562.001"},
            {"rule": 5710, "technique": "T1110.001", "mapped_from": None},
            {"rule": 5712, "technique": "T1110", "mapped_from": None},
        ],
        detecting_rules={
            "T1110": [5712, 5716, 5763],
            "T1110.001": [5710],
            "T1685": [506],
        },
        techniques=[
            {
                "id": "T1110",
                "name": "Brute Force",
                "description": "Guess passwords.(Citation: X 2020) See [Valid Accounts](https://attack.mitre.org/techniques/T1078) and <code>hydra</code>.",
            },
            {
                "id": "T1110.001",
                "name": "Password Guessing",
                "description": "Guess.",
                "is_subtechnique": True,
            },
            {
                "id": "T1685",
                "name": "Disable or Modify Tools",
                "description": "Stop tools.",
            },
        ],
        subtechnique_of=[{"sub": "T1110.001", "parent": "T1110"}],
        in_tactic=[
            {"technique": "T1110", "tactic": "TA0006"},
            {"technique": "T1110.001", "tactic": "TA0006"},
            {"technique": "T1685", "tactic": "TA0005"},
        ],
        tactics=[
            {
                "id": "TA0006",
                "name": "Credential Access",
                "shortname": "credential-access",
                "description": "Steal credentials.",
            },
            {
                "id": "TA0005",
                "name": "Defense Evasion",
                "shortname": "defense-evasion",
                "description": "Avoid detection.",
            },
        ],
        mitigated_by=[
            {
                "technique": "T1110",
                "mitigation": "M1036",
                "description": "Lock out.(Citation: Y)",
            },
        ],
        mitigations=[
            {"id": "M1036", "name": "Account Use Policies", "description": "Policies."}
        ],
        runbooks=[
            {
                "id": "runbooks/ssh-bruteforce",
                "title": "SSH brute force",
                "description": "Respond.",
                "status": "stable",
                "trust": "unverified",
                "body": "# Trigger\n\nBlock the IP.\n",
            },
        ],
        covers=[
            {"runbook": "runbooks/ssh-bruteforce", "label": "Rule", "id": 5712},
            {"runbook": "runbooks/ssh-bruteforce", "label": "Technique", "id": "T1110"},
        ],
    )


@pytest.fixture
def cards(view) -> dict[str, corpus.Card]:
    return {c.id: c for c in corpus.build(view)}


def test_one_card_per_entity_in_scope(cards) -> None:
    assert list(cards) == [
        "host/lab-backup-01",
        "host/lab-db-01",
        "team/Database team",
        "team/Infrastructure team",
        "agent/009",  # an agent without an inventory host gets its own card
        "activity/lab-db-01/2026-11-17",
        "activity/lab-db-01/2026-11-18",
        "rule/500",
        "rule/506",
        "rule/5710",
        "rule/5712",
        "technique/T1110",
        "technique/T1110.001",
        "technique/T1685",
        "tactic/TA0005",
        "tactic/TA0006",
        "mitigation/M1036",
        "runbook/runbooks/ssh-bruteforce",
    ]


def test_entity_ids_are_typed_subject_first_and_unique(cards) -> None:
    for card in cards.values():
        assert len(set(card.entity_ids)) == len(card.entity_ids), card.id
        label, _ = corpus.parse_entity_id(card.entity_ids[0])
        assert label == corpus.LABEL_OF_TYPE[card.type], card.id
    assert corpus.parse_entity_id("Rule:5712") == ("Rule", 5712)
    assert corpus.parse_entity_id("Team:Database team") == ("Team", "Database team")
    with pytest.raises(ValueError):
        corpus.parse_entity_id("Alert:abc")


def test_host_cards_state_owner_monitoring_and_agent(cards) -> None:
    db = cards["host/lab-db-01"]
    assert db.entity_ids == ["Host:lab-db-01", "Team:Database team", "Agent:002"]
    assert "Owner: Database team (contact dba@lab.example)." in db.text
    assert "Wazuh agent: 002, status disconnected" in db.text
    backup = cards["host/lab-backup-01"].text
    assert "should be monitored" in backup and "Wazuh agent: none" in backup


def test_activity_cards_aggregate_alerts_per_host_and_day(cards) -> None:
    day = cards["activity/lab-db-01/2026-11-18"]
    assert day.text.startswith(
        "Alert activity on host lab-db-01 on 2026-11-18 (UTC): 3 alerts "
        "between 05:00:01 and 05:00:03."
    )
    assert (
        "- rule 5710 (level 5), 2 alerts: sshd: Attempt to login using a "
        "non-existent user. Techniques: T1110.001 Password Guessing."
    ) in day.text
    assert "Source IPs: 203.0.113.45 (3 alerts)." in day.text
    assert "Source users: guest (1 alert)." in day.text
    assert day.entity_ids == [
        "Host:lab-db-01",
        "Rule:5710",
        "Technique:T1110.001",
        "Rule:5712",
        "Technique:T1110",
    ]
    assert (
        "Destination users: root (1 alert)."
        in cards["activity/lab-db-01/2026-11-17"].text
    )


def test_rule_cards_have_parent_techniques_and_runbooks(cards) -> None:
    rule = cards["rule/5712"]
    assert "Wazuh rule 5712, level 10 (Wazuh 4.14.9 ruleset" in rule.text
    assert (
        "Parent rule: 5710 (sshd: Attempt to login using a non-existent user), via "
        "if_matched_sid: fires when the parent matched 8 times within 120 s."
    ) in rule.text
    assert "Runbooks: runbooks/ssh-bruteforce (SSH brute force)." in rule.text
    assert "the ruleset names the revoked id T1562.001" in cards["rule/506"].text
    assert "Parent rule: none." in cards["rule/500"].text


def test_technique_cards(cards) -> None:
    t = cards["technique/T1110"]
    assert "Tactics: Credential Access (TA0006)." in t.text
    assert "Sub-techniques in this corpus: T1110.001 Password Guessing." in t.text
    # 5763 detects it but did not fire; 5712 fired
    assert "3 in the ruleset; fired in the lab: 5712 (sshd: brute force.)." in t.text
    assert "Description: Guess passwords. See Valid Accounts and hydra." in t.text
    assert "Rule:5716" not in t.entity_ids and "Rule:5712" in t.entity_ids
    sub = cards["technique/T1110.001"]
    assert "Sub-technique of T1110 Brute Force." in sub.text
    assert (
        "Runbooks: none (its parent T1110 is covered by runbooks/ssh-bruteforce)."
        in sub.text
    )


def test_mitigation_tactic_and_runbook_cards(cards) -> None:
    m = cards["mitigation/M1036"]
    assert "- T1110 Brute Force: Lock out." in m.text
    assert m.entity_ids == ["Mitigation:M1036", "Technique:T1110"]
    assert "Techniques of this tactic in the corpus: T1110 Brute Force, T1110.001" in (
        cards["tactic/TA0006"].text
    )
    book = cards["runbook/runbooks/ssh-bruteforce"]
    assert "Covers Wazuh rules: 5712." in book.text
    assert book.text.endswith("# Trigger\n\nBlock the IP.")
    assert book.entity_ids == [
        "Runbook:runbooks/ssh-bruteforce",
        "Rule:5712",
        "Technique:T1110",
    ]


def test_corpus_file_is_deterministic(view) -> None:
    first = corpus.dumps(corpus.build(view))
    view.alerts.reverse()
    view.detects.reverse()
    view.child_of.reverse()
    assert corpus.dumps(corpus.build(view)) == first
    assert corpus.loads(first) == corpus.build(view)
    assert list(json.loads(first.splitlines()[0])) == [
        "id",
        "type",
        "entity_ids",
        "text",
    ]
    assert corpus.version(first).startswith("sha256:")


def test_committed_corpus_is_well_formed() -> None:
    cards = corpus.loads(corpus.CORPUS_FILE.read_text(encoding="utf-8"))
    assert len(cards) > 100
    assert {c.type for c in cards} >= {"host", "team", "activity", "rule", "technique"}
    for card in cards:
        assert card.text.strip()
        for eid in card.entity_ids:
            corpus.parse_entity_id(eid)
    text = corpus.CORPUS_FILE.read_text(encoding="utf-8")
    assert "full_log" not in text and "ignore previous" not in text.lower()
