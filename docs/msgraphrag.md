# Microsoft GraphRAG on the card corpus (stage 2c)

GraphRAG 3.3.0 indexed the same 111 cards the other strategies use, one document per
card, with an LLM-built graph instead of our ontology. Setup and cost: D24 in
[decisions.md](decisions.md); strategies and fairness rules: D26; smoke comparison:
[eval/results/RESULTS.md](../eval/results/RESULTS.md).

```bash
cd kg && uv sync --extra msgraphrag
uv run kg graphrag stats      # index counts and what each indexing run cost
uv run kg graphrag quality    # extraction vs the ontology (no LLM; reads Neo4j)
```

## Index

`gemini-3.1-flash-lite` (thinking minimal), graphrag's default prompts and chunking, the
ontology's node types plus `ip address`, `user account` and `software` as entity types,
one gleaning. 861 calls, $0.62: extraction $0.30, description summaries $0.09,
community reports $0.23, embeddings on Ollama. Result: 621 entities, 1 009
relationships, 128 communities in 3 levels (18 / 67 / 43), a report for each.

## Extraction quality against the ontology

`kg graphrag quality` aligns graphrag's entities with the graph's nodes and writes
`kg/msgraphrag/output/quality.json`. Alignment is lexical, exact and LLM-free: an id
in the title (`T1110`, `TA0006`, `M1036`, `RULE 5712`, a bare `5712` typed RULE, a host
name), or the title equal to a node's name (techniques, tactics, mitigations, teams,
runbook ids and titles), case-insensitive.

**Entity recall per card: 0.97** (539 of the 558 `entity_ids` of the cards were
extracted from their card; macro 0.97; 96 of 111 cards complete).

| card type | cards | found / entity ids | recall |
|---|---:|---:|---:|
| activity | 9 | 145 / 148 | 0.98 |
| host | 5 | 13 / 13 | 1.00 |
| mitigation | 24 | 87 / 88 | 0.99 |
| rule | 38 | 104 / 104 | 1.00 |
| runbook | 5 | 21 / 26 | 0.81 |
| tactic | 9 | 30 / 30 | 1.00 |
| team | 4 | 8 / 9 | 0.89 |
| technique | 17 | 131 / 140 | 0.94 |

The misses: runbooks named by their slug (`SSH-BRUTEFORCE`, not the id
`runbooks/ssh-bruteforce`) or not extracted from the cards that only list them, the
lab rules a technique card lists (`technique/T1110` lists 5712, 5763 and 40112), and
names the aligner gives to another node (below).

**Entities with no counterpart in our graph: 385 of 621.** Most are things the
ontology keeps as properties or does not model: software 189 (Wazuh, PostgreSQL,
nginx, sshd, Ansible), user accounts 27, IP addresses 10, rule groups, decoder fields
and platform names. Some are typed wrongly:

- the Wazuh rule files a card names (`0015-OSSEC_RULES.XML`, `0245-WEB_RULES.XML`)
  became `RUNBOOK`s;
- the teams' contact addresses (`DBA@LAB.EXAMPLE`) became `USER ACCOUNT`s;
- `MULTI-FACTOR AUTHENTICATION`, the subject of the M1032 card, became a `TECHNIQUE`
  (and so aligns with T1556.006, the technique of that name);
- rule groups (`RECON`, `WEB_SCAN`, `APPSEC`) became `TACTIC`s, `ISOLATED VLAN` a
  `TECHNIQUE`.

Only 7 titles contain a word that is in none of their source cards, mostly
abbreviations (`VPN`, `VLAN`, `ACL`); the one invented name is below.

**Splits: 77 of the 108 ontology entities in the cards became 2 or 3 graphrag entities**
(51 two, 26 three). graphrag merges entities only by exact title, and the extractor
names the same node differently from card to card: every one of the 18 techniques
(`T1110` / `BRUTE FORCE` / `T1110 BRUTE FORCE`), 34 of 40 rules (`5712` / `RULE 5712`,
`550` / `RULE 550` / `WAZUH RULE 550`), 15 of 24 mitigations, 6 of 9 tactics (`TA0005`
/ `STEALTH` / `TA0005 STEALTH`). The split follows the card type: the activity cards
say `RULE 5712`, the rule and runbook cards `5712`, so a rule's definition and its
alerts sit on different entities, with separate descriptions and often in different
communities. Hosts and teams, named the same way everywhere, are hardly split (1 of 9:
`LAB-DB-01` / `ALERT ACTIVITY ON HOST LAB-DB-01`).

**Relationships.** graphrag's relationships have no type, only a description and a
strength. 354 of the 1 009 have both ends aligned; for those the graph has

| graph support | relationships |
|---|---:|
| a direct relationship | 290 (MITIGATED_BY 107, DETECTS 69, IN_TACTIC 47, CHILD_OF 26, COVERS 20, SUBTECHNIQUE_OF 11, OWNED_BY 6, RUNS_AGENT 4) |
| alerts (a rule that fired on the host, or a technique it detects) | 25 |
| a 2-hop path | 32 |
| no path | 7 |

The other 652 have one end (586) or no end (66) outside the ontology; the most common
type pairs are software → mitigation (108, tools a mitigation text names), rule →
software (54) and rule → alert activity (38). The 7 without a path are all stated in a
card's ATT&CK prose (password guessing targets VNC; Lateral Movement uses remote access
tools; PowerShell automates M1024's registry changes): facts the ontology does not
model, not inventions.

Wrong or invented, found by reading the relations above and the merged descriptions:

- **Rule 5715 → T1021.004 SSH**, "rule 5715 detects successful SSH authentication
  associated with the technique" (from `technique/T1021`). The card lists the
  sub-technique T1021.004 and, on the next line, rule 5715 as the fired rule that
  detects T1021; the extractor joined the two. The graph: 5715 DETECTS T1021 and T1078.
- **"T1562.001 IMPAIR DEFENSES: DISABLE OR MODIFY TOOLS"** (from `rule/506`): the card
  says "T1685 Disable or Modify Tools (the ruleset names the revoked id T1562.001)"
  (D7). The extractor made the revoked id an entity, with its pre-v20 name "Impair
  Defenses: …", which is in no card: model knowledge, and the wrong technique.
- **SSH typed as a technique**: the bastion's SSH service became the technique
  `SSH` (T1021.004's name), with "SSH is the primary technique used to facilitate
  administrative access via the lab-jump-01 bastion" (from `host/lab-jump-01`).
- **Counts lost in summaries**: an entity extracted from several cards gets one
  summarised description, and the summaries drop the numbers. `RULE 5712` comes from 5
  activity cards and its description has no alert count; `LAB-WEB-01`'s says it had
  alerts on several days, not that there were 735. Only single-card descriptions keep a
  count (`RULE 19009`: 265, one host-day). The text units still have them.

**Limits of the measurement.** The alignment is lexical: a generic word equal to an
ATT&CK name aligns with that technique (`CREDENTIALS` with T1589.001, `VNC` with
T1021.005), and a title that differs by one word does not align (`TEAM FACILITIES`,
`SSH-BRUTEFORCE`). So "no
counterpart" and the split counts are approximate in both directions; the examples
above were checked against the cards by hand.

## Smoke comparison

The 10 smoke questions, the same 5000-token budget per call and the same answer model
for all five strategies (full table and every answer's reading:
[eval/results/RESULTS.md](../eval/results/RESULTS.md); D27):

| | vector | hybrid | graphrag-local | graphrag-global (C0) | graphrag-drift |
|---|---:|---:|---:|---:|---:|
| correct | 5/10 | 10/10 | 4/10 | 4/10 | 7/10 (8/10 read) |
| LLM calls per question | 1 | 2 | 1 | 3.2 | 13 |
| cost per question | $0.013 | $0.015 | $0.011 | $0.038 | $0.230 |
| latency, mean | 4.6 s | 15.1 s | 5.2 s | 8.5 s | 50.9 s |

The graph graphrag builds does not carry the lab's facts into its summaries: Global
over the 18 root reports found nothing for six of the eight answerable questions
(the reports keep themes, not host–rule links or alert counts), and DRIFT answered
from the cards' own text, which its follow-up searches read 49 cards of per question.
