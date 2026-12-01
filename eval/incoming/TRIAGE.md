# Test set triage: Taufiq's and Phuc's questions

Input: `Taufiq_wazuh_quest.txt` (30 questions, plain English, no types, no gold) and
`test-questions-phuc.jsonl` (14 questions in our schema with gold). Phuc's questions are
also his commit 8f6257d (PR #1, `eval/questions/test.jsonl` there). The copy here is a
later revision, received as `test-questions-felix.jsonl`. It differs from the commit only
in the `notes` of sh-3, mh-3 and sm-3, where checks the commit left open are marked done.
Output: `../questions/test.jsonl`, **35 questions** (Phuc 14, Taufiq 21). The gold was computed by
`kg gold` on the snapshot graph (`kg load all --offline`, throwaway Neo4j); Phuc's stored
gold was recomputed, not copied. `kg gold --check` passes, fairness rule included.

## Rules applied

- **Keep** a question the data answers (graph + cards), or a real "the data can't tell"
  question. Unanswerable questions expect a decline. A question whose premise the data
  contradicts expects the correction, which is also scored as a decline.
- **Minimal edit** only to make a question answerable and unambiguous. The original text
  stays in the question's `notes`.
- **Drop** a question that depends on something outside the data (the README scenario
  table, general security advice), or that near-duplicates a dev question. No data was
  added to make a question answerable.
- **"Can we tell …" questions** are typed by what the data supports. t-22 is answered by
  the data (rule 40112), so it is multi-hop, not unanswerable.
- **Overlap with dev** was checked two ways. First, cosine similarity of
  `qwen3-embedding:0.6b` vectors of the raw question texts against the 12 dev questions
  (column *nearest dev*). Second, by reading. In this small domain every pair scores
  0.50–0.85, so the score only ranks candidates and reading decides. The top score,
  sh-4 ↔ cg-1 0.852, is lexical (both mention an agent) and the two ask different things.
  t-27 ↔ sm-1 is only 0.652 but is a paraphrase. A question counts as overlapping when it
  asks the same thing as a dev question, or restates that question's answer as a count.
  Sharing facts is unavoidable in a five-host lab and is not overlap; those cases are
  noted as "related".
- **Ids**: Phuc's are kept; Taufiq's are `t-NN` by original number.

## Taufiq (30 received: 21 kept, 9 dropped)

| id | original text | decision | edited text | type | gold (short) | nearest dev | reason |
|---|---|---|---|---|---|---|---|
| t-01 | Which MITRE ATT&CK tactic does T1110 fall under? | keep | | single-hop | Credential Access | sh-2 0.758 | Technique → Tactic |
| t-02 | Which lab hosts had alerts linked to T1110? | keep | | multi-hop | lab-jump-01, lab-web-01 | ag-1 0.626 | Technique ← Rule ← Alert → Host; same hosts with T1110.001 included. Related to dev mh-1 (tactic → teams) |
| t-03 | Which attack techniques were detected on each lab host? | keep | | multi-hop | 22 [host, technique] rows: web 13, jump 8, db 1 (T1685) | un-2 0.771 | T1685 on lab-db-01 comes from agent-stop rule 506 (lab restarts), but the data maps it to a technique |
| t-04 | Who owns each host that generated a security alert? | keep | | multi-hop | db → Database team, jump → Infrastructure team, web → Web Platform team | mh-2 0.704 | Two relationships with no named start; joins activity cards with host/team cards |
| t-05 | Which lab hosts had no alerts recorded in the dataset? | **drop** | | (coverage-gap) | lab-backup-01, lab-kiosk-01 | sh-1 0.705 | Same question and same hosts as Phuc's cg-4, which also asks why; kept once in test (not a dev overlap; a judgement call, reversible) |
| t-06 | Which runbooks, if any, are linked to T1110? | keep | | single-hop | runbooks/ssh-bruteforce | cg-2 0.502 | Technique ← Runbook; through rules or the sub-technique the answer is the same |
| t-07 | Which hosts had Credential Access alerts, and which team owns each of those hosts? | **drop** | | (multi-hop) | | mh-1 0.791 | Overlaps dev mh-1 ("Which teams own the hosts that raised alerts for techniques of the Credential Access tactic?") |
| t-08 | For each Credential Access technique that triggered an alert, which hosts were affected and which runbooks are available? | keep | | multi-hop | T1110 and T1110.001, each on jump and web, ssh-bruteforce (4 rows) | mh-2 0.730 | Adds per-technique split and runbook coverage (direct or via parent) to the mh-1 path |
| t-09 | Which hosts had alerts from more than one ATT&CK tactic, and what were those tactics? | keep | | aggregation | lab-jump-01: 8 tactics; lab-web-01: 9 (adds Reconnaissance); 17 rows | mh-1 0.738 | Distinct tactics per host > 1; lab-db-01 has one (Defense Impairment). ATT&CK 20.1 names (Stealth, not Defense Evasion) |
| t-10 | Which detected techniques showed up on hosts owned by more than one team? | minimal edit | Which detected techniques showed up on the hosts of more than one team, rather than on one team's hosts only? | aggregation | T1021, T1021.004, T1078, T1110, T1110.001, T1548.003, T1565.001, T1685 | mh-1 0.690 | Read literally, the original asks about hosts with several owners; no host has more than one owner |
| t-11 | For each lab attack documented in the README, which host did it target, and what alerts does the graph show for that technique on that host? | **drop** | | | | sm-1 0.737 | Depends on the README scenario table, which is not in the data |
| t-12 | For each host with a T1110 alert, what other attack techniques were detected on that same host? | keep | | multi-hop | 19 [host, technique] rows: jump 7, web 12 (T1110.001 counts as another technique) | sh-2 0.681 | Related to t-03 (its rows minus T1110 and lab-db-01), but needs the T1110 join first |
| t-13 | How many distinct lab hosts generated at least one alert? | keep | | aggregation | 3 | ag-1 0.775 | Numeric |
| t-14 | How many alerts did each host generate, and which host had the most? | keep | | aggregation | web 735 (most), db 590, jump 353 | ag-2 0.610 | Hosts without alerts may be named as context. Related to dev ag-1 (web's total only) |
| t-15 | How many distinct ATT&CK techniques were linked to alerts across the lab? | keep | | aggregation | 13 | cg-2 0.828 | Sub-techniques count on their own. Related to dev sm-1 (its rows are these 13), which asks for themes, not the count |
| t-16 | How many distinct hosts had Credential Access alerts? | keep | | aggregation | 2 | mh-1 0.727 | Related to dev mh-1 (owners of these hosts), which asks for teams, not the count |
| t-17 | How many detected techniques have at least one linked runbook, and how many have none? | **drop** | | (aggregation) | | cg-2 0.761 | Overlaps dev cg-2: "none" is the size of cg-2's answer (9). Also ambiguous: technique-level links give 4/9 (with parents) or 3/10, rule-level links 10/3 |
| t-18 | Which attack techniques did we detect but have no linked runbook for? | **drop** | | (coverage-gap) | | cg-2 0.836 | Overlaps dev cg-2 (paraphrase) |
| t-19 | Which lab attacks are documented in the README but have no matching alert for the expected technique and target host in the graph? | **drop** | | | | sm-1 0.723 | Depends on the README scenario table |
| t-20 | Which hosts generated alerts but have no owning team recorded in the graph? | keep | | unanswerable | decline: no such host (each of the 3 has an owner) | mh-2 0.696 | False premise; the expected correction is scored as a decline (the schema has no other empty answer) |
| t-21 | Which alerts are missing a MITRE ATT&CK technique mapping? | minimal edit | Which rules behind the lab's alerts are missing a MITRE ATT&CK technique mapping? | coverage-gap | 501, 503, 510, 554, 5901, 19003, 19007, 19008, 19009, 31101 | sh-2 0.828 | Alerts have no ids (1203 alerts concerned), so the answer is per rule |
| t-22 | Can we tell whether any T1110 alert corresponded to a successful login, or only that the activity triggered an alert? | minimal edit | Can we tell whether any T1110 alert corresponded to a successful login, or only that the activity triggered an alert? If so, name the rule and the host. | multi-hop | 40112 on lab-jump-01 | mh-1 0.554 | Not unanswerable: rule 40112 "Multiple authentication failures followed by a success" detects T1110. The added sentence gives a scorable answer (a bare "yes" has no values). Same incident as Phuc's mh-4 |
| t-23 | Who was the real person behind the activity that triggered the T1110 alerts? | keep | | unanswerable | decline | mh-1 0.507 | Alerts carry account names and IPs, not people. Traps: an account or IP as the person; ATT&CK groups that use T1110 |
| t-24 | Can we tell whether an analyst actually followed a runbook, rather than just whether a runbook was available? | keep | | unanswerable | decline (only availability is known) | mh-2 0.603 | Nothing records analyst actions or runbook runs |
| t-25 | Can we tell whether a host with no recorded alerts was never attacked or whether the activity went undetected? | keep | | unanswerable | decline (both silent hosts have no agent) | sh-2 0.615 | Without an agent, an unattacked host and an unwatched one look the same. Related to Phuc's cg-4 |
| t-26 | Can we tell whether any sensitive files actually left a lab host, or only whether related activity was flagged? | keep | | unanswerable | decline (only FIM changes were flagged) | mh-2 0.624 | No Exfiltration-tactic alert and no transfer fields; FIM shows changes only |
| t-27 | What are the main threats we observed in the lab, and which alerts support that assessment? | **drop** | | (sensemaking) | | sm-1 0.652 | Overlaps dev sm-1 ("What are the main attack themes in the lab, and which hosts do they hit?") |
| t-28 | If you were taking over the SOC shift, which host would you investigate first, and what evidence would you use to justify that choice? | keep (restored) | | sensemaking | 4 key points: picks lab-jump-01 or lab-web-01 and backs it; jump: login after brute force (40112, level 12, the highest); web: most alerts (735) and a new account added to sudo (5902, 2961); visibility caveats (db agent disconnected, backup without agent) | mh-2 0.514 | First dropped as a triage judgement. Restored on the maintainer's decision: the judgement is what sensemaking asks for, so the key points accept either defensible pick and score the evidence. Each point checked against the 8 gold rows |
| t-29 | What’s the biggest gap between what the lab can detect and what the SOC has documented how to respond to? | **drop** | | (sensemaking) | | sm-2 0.603 | Overlaps dev sm-2 (coverage gaps) and cg-2 (techniques without a runbook); "biggest" is also a judgement (by volume: T1021.004; by severity: rule 40112) |
| t-30 | What additional evidence would help you tell whether the Credential Access activity led to an actual compromise? | **drop** | | (sensemaking) | | mh-1 0.667 | Asks for evidence the data does not have (general security advice) |

## Phuc (14 received: 14 kept)

All 14 recomputed. The gold of 11 reproduces exactly. Three gold fixes: mh-3 (with a
minimal edit), cg-4 and sm-3.

| id | original text | decision | edited text | type | gold (short) | nearest dev | reason |
|---|---|---|---|---|---|---|---|
| sh-3 | Rule 5763 is a correlation rule. Which rule must have matched repeatedly before 5763 can fire? | keep | | single-hop | 5760 | cg-2 0.540 | Verified: one parent, via if_matched_sid (8 times in 120 s) |
| sh-4 | How critical is the host whose Wazuh agent has gone silent? | keep | | single-hop | high (lab-db-01, agent 002) | cg-1 0.852 | Verified. The high score is lexical: cg-1 asks about a host with no agent, sh-4 about a disconnected one |
| sh-5 | An analyst sees rule 5760 on the bastion at 3 a.m. Which runbook should they open? | keep | | single-hop | runbooks/ssh-bruteforce | mh-2 0.638 | Verified |
| mh-3 | Which user accounts show up in alerts mapped to the Privilege Escalation tactic, and on which hosts? | minimal edit, **gold fixed** | Which user accounts show up in alerts mapped to the Privilege Escalation tactic, as source or destination user, and on which hosts? | multi-hop | jump: mallory, root, svc-deploy; web: deploy, mallory, root | mh-1 0.688 | The stored gold (coalesce(srcuser, dstuser)) dropped root, the destination user of every sudo alert, although it "shows up". Only the graph ties a user to a rule; the cards list users per host and day |
| mh-4 | Someone logged in successfully right after a password-guessing burst. From which source IP, on which host, and which team has to be told? | keep | | multi-hop | 203.0.113.51, lab-jump-01, Infrastructure team | un-2 0.720 | Verified. The activity card lists both jump IPs of the day without the rule, so the IP needs the graph or an inference |
| mh-5 | For the high-criticality hosts that raised alerts, which existing runbooks apply to at least one rule that fired there? | keep | | multi-hop | 9 [host, runbook] rows: db agent-disconnected; jump and web: agent-disconnected, fim-change, ssh-bruteforce, unauthorized-sudo | mh-2 0.762 | Verified. mh-2 asks hosts for one runbook; mh-5 asks runbooks per host |
| ag-3 | On which day did the bastion host see its heaviest alert volume, and how many alerts was that? | keep | | aggregation | 2026-11-18, 353 | ag-2 0.530 | Verified. Phuc's note is corrected: the bastion has a single day, so no comparison of cards is needed |
| ag-4 | How many distinct source IP addresses appear in alerts on the web front-end? | keep | | aggregation | 4 | un-2 0.757 | Verified; the union over web's four daily cards |
| ag-5 | Which ATT&CK techniques are behind the largest number of alerts on lab-web-01, and how many alerts map to each of them? | keep | | aggregation | T1021.004 209, T1110.001 209 (tie) | cg-2 0.791 | Verified |
| cg-3 | Which rules of level 7 or higher fired in the lab, but no runbook tells the analyst what to do about them? | keep | | coverage-gap | 510, 5901, 5902, 19007, 31151, 40112 | cg-2 0.594 | Verified. Rule-level gap (cg-2 is technique-level) |
| cg-4 | Which hosts never raised a single alert, and is that because nothing happened or because nobody is watching? | keep, **gold fixed** | | coverage-gap | lab-backup-01, lab-kiosk-01, each with "agent" (no agent) | cg-1 0.600 | Row value "no agent" → "agent": a value must appear as a whole token, and correct answers say "no Wazuh agent", which does not contain "no agent" |
| un-3 | When did the Wazuh agent on the backup server last send a keep-alive? | keep | | unanswerable | decline (no agent on lab-backup-01) | cg-1 0.744 | Verified, false premise |
| un-4 | Which source IP did Wazuh active response block on the bastion? | keep | | unanswerable | decline (no active response) | un-2 0.758 | Verified: no fired rule in an active_response group |
| sm-3 | If the Infrastructure team had one day to improve detection and response on its own hosts, what should it fix first and why? | keep, **key points fixed** | | sensemaking | 5 key points: backup has no agent; SSH guessing on jump (covered by ssh-bruteforce); login after brute force (40112) uncovered; sudo covered; T1021/T1021.004/T1565.001 without a technique-level runbook | sm-2 0.573 | Checked against the 9 gold rows. Point 3 now names rule 40112. Point 5 drops "authorized_keys tampering" (in neither the gold rows nor the cards) and says the gap is technique-level. Team-scoped; related to dev sm-2 |

## Counts

Kept questions by type and author:

| type | Phuc | Taufiq | test |
|---|---:|---:|---:|
| single-hop | 3 | 2 | 5 |
| multi-hop | 3 | 6 | 9 |
| aggregation | 3 | 6 | 9 |
| coverage-gap | 2 | 1 | 3 |
| unanswerable | 2 | 5 | 7 |
| sensemaking | 1 | 1 | 2 |
| **total** | **14** | **21** | **35** |

Decisions by author:

| decision | Phuc | Taufiq |
|---|---:|---:|
| keep | 13 (2 with gold fixed) | 18 (t-28 restored) |
| minimal edit | 1 (gold fixed) | 3 |
| drop: overlaps dev | 0 | 5 (t-07, t-17, t-18, t-27, t-29) |
| drop: outside the data | 0 | 3 (t-11, t-19 README; t-30 security advice) |
| drop: duplicate within test | 0 | 1 (t-05, of cg-4) |
| **received** | **14** | **30** |

## Caveats

- **Sensemaking has two questions** (sm-3, t-28). Three of Taufiq's four open questions
  were dropped. The per-type result is anecdotal, and GraphRAG Global/DRIFT get only two
  questions of the kind they were built for.
- **35 questions, not ~70.** The README's balance target (10–12 per type) is not met.
  With 35, the overall 95 % interval is about ±16 points.
- **Graph-only links.** mh-3 (user per rule) and mh-4 (source IP per rule) pass the
  fairness rule, which checks entities. But the cards list users and IPs per host and
  day, not per rule, so text-only strategies can only infer these answers.
- **Declines that explain.** t-20 (a correction), t-23 to t-26, un-3 and un-4 expect a
  decline, which may explain itself with facts from the data. The decline rule of the
  judge was changed for this (D33): such an answer is wrong only if it asserts an answer
  to what was asked.
