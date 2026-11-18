"""Entity linking without an LLM (fake graph): ids, names, the vector fallback."""

from types import SimpleNamespace

import pytest

from kg.retrieval import linking

NODES = {
    "Technique": {"T1110": "Brute Force", "T1110.001": "Password Guessing",
                  "T1204": "User Execution", "T1021.004": "SSH"},
    "Tactic": {"TA0006": "Credential Access", "TA0002": "Execution"},
    "Mitigation": {"M1036": "Account Use Policies"},
    "Rule": {5710: "sshd: Attempt to login using a non-existent user",
             5712: "sshd: brute force", 5763: "sshd: brute force"},
    "Agent": {"002": "lab-db-01"},
}  # fmt: skip
NAMED = [
    {"label": "Host", "id": "lab-db-01", "names": ["lab-db-01"]},
    {"label": "Host", "id": "lab-db-012", "names": ["lab-db-012"]},
    {"label": "Team", "id": "Database team", "names": ["Database team"]},
    {"label": "Runbook", "id": "runbooks/unauthorized-sudo",
     "names": ["runbooks/unauthorized-sudo", "Unauthorized sudo", "unauthorized sudo"]},
    {"label": "Runbook", "id": "runbooks/ssh-bruteforce",
     "names": ["runbooks/ssh-bruteforce", "SSH brute force", "ssh bruteforce"]},
]  # fmt: skip


class FakeGraph:
    def __init__(self, cards=None) -> None:
        self.cards = cards or []
        self.fulltext: list[str] = []

    def query(self, cypher: str, params=None) -> list[dict]:
        if cypher.startswith("MATCH (h:Host) RETURN 'Host'"):
            return NAMED
        if "FULLTEXT INDEX entity_names" in cypher:
            self.fulltext.append(params["q"])
            words = set(params["q"].split(" OR "))
            return [  # the index proposes every name sharing a word
                {"label": label, "id": i, "name": name}
                for label in ("Technique", "Tactic", "Mitigation")
                for i, name in NODES[label].items()
                if words & set(name.lower().split())
            ]
        label = cypher.split("MATCH (n:")[1].split(")")[0]
        return [
            {"id": i, "name": NODES[label][i]}
            for i in params["ids"]
            if i in NODES[label]
        ]

    def retriever(self, factory, **kwargs):
        rows = self.cards

        def search(query_text, top_k):
            return SimpleNamespace(
                items=[SimpleNamespace(metadata=r) for r in rows[: top_k * 3]]
            )

        return SimpleNamespace(search=search)


def ids(links) -> list[str]:
    return [link.entity_id for link in links]


@pytest.mark.parametrize(
    ("question", "expected"),
    [
        ("Which MITRE technique does Wazuh rule 5712 detect?", ["Rule:5712"]),
        ("Compare rules 5710, 5712 and 5763", ["Rule:5710", "Rule:5712", "Rule:5763"]),
        ("What is sid 5710?", ["Rule:5710"]),
        ("Is rule 99999 noisy?", []),  # not in the graph: no link
        (
            "Mitigations for t1110.001 and M1036?",
            ["Technique:T1110.001", "Mitigation:M1036"],
        ),
        ("Which techniques are in TA0006?", ["Tactic:TA0006"]),
        ("Is agent 002 alive?", ["Agent:002"]),
        ("How many alerts in 24 hours at level 10?", []),  # bare numbers are not rules
    ],
)
def test_exact_ids(question, expected) -> None:
    linker = linking.Linker(FakeGraph())
    assert ids(linker.by_id(question)) == expected


def test_exact_names_are_whole_phrases() -> None:
    linker = linking.Linker(FakeGraph())
    assert ids(linker.by_name("Who owns lab-db-01?")) == ["Host:lab-db-01"]
    assert ids(linker.by_name("Who owns LAB-DB-012?")) == ["Host:lab-db-012"]
    assert ids(linker.by_name("Which hosts does the Database team own?")) == [
        "Team:Database team"
    ]
    assert ids(linker.by_name("alerts of the unauthorized sudo runbook")) == [
        "Runbook:runbooks/unauthorized-sudo"
    ]
    assert ids(linker.by_name("hosts of the Credential Access tactic")) == [
        "Tactic:TA0006"
    ]
    assert linker.by_name("credential theft by brute forcing") == []  # not a phrase


def test_a_shorter_attack_name_inside_a_longer_one_is_dropped() -> None:
    linker = linking.Linker(FakeGraph())
    # "Execution" (TA0002) is inside "User Execution" (T1204)
    assert ids(linker.by_name("What is user execution?")) == ["Technique:T1204"]
    # a runbook title does not swallow the ATT&CK names inside it
    assert set(ids(linker.by_name("How do I handle SSH brute force?"))) == {
        "Runbook:runbooks/ssh-bruteforce",
        "Technique:T1021.004",
        "Technique:T1110",
    }


def test_fulltext_query_is_plain_words_without_stopwords() -> None:
    graph = FakeGraph()
    linking.Linker(graph).by_name("Which (rules) detect *Brute* Force? OR NOT")
    assert graph.fulltext == ["rules OR detect OR brute OR force OR not"]


def test_link_scores_and_order() -> None:
    links = linking.Linker(FakeGraph()).link("Did rule 5712 fire on lab-db-01?")
    assert [(lk.entity_id, lk.how, lk.score) for lk in links] == [
        ("Rule:5712", "id", 1.0),
        ("Host:lab-db-01", "name", 0.9),
    ]


CARDS = [
    {"card": "host/lab-db-01", "subject": "Host:lab-db-01", "label": "Host",
     "id": "lab-db-01", "name": "lab-db-01", "score": 0.8},
    {"card": "host/lab-db-01", "subject": "Host:lab-db-01", "label": "Team",
     "id": "Database team", "name": "Database team", "score": 0.8},
    {"card": "team/Database team", "subject": "Team:Database team", "label": "Team",
     "id": "Database team", "name": "Database team", "score": 0.7},
]  # fmt: skip


def test_vector_fallback_only_when_nothing_is_named() -> None:
    linker = linking.Linker(FakeGraph(CARDS))
    links = linker.link("Which database owner is responsible?")
    assert [(lk.entity_id, lk.how, lk.score) for lk in links] == [
        ("Host:lab-db-01", "vector", 0.8),
        ("Team:Database team", "vector", 0.7),  # its own card beats 0.8 / 2
    ]
    assert ids(linker.link("Who owns lab-db-01?")) == ["Host:lab-db-01"]
    assert linking.Linker(FakeGraph(CARDS), fallback=False).link("anything") == []
