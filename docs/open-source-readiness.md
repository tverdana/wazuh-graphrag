# Open-source readiness (report, 2026-12-01, updated 2026-12-15)

The license files proposed here were added on 2026-12-15 (§4). Nothing was published
and no history was rewritten. This is a technical inventory, not legal advice.

**One repository is already public:** `tverdana/wazuh-assistant`, the homework
(GitHub visibility *public*, `main` at 3563a1f of 2026-10-25, no license file). Its
history is an ancestor of this repository's `main`, so everything below about the
homework commits applies to it today. The final project is `tverdana/wazuh-graphrag`
(private).

## 1. Secrets

Run again on 2026-12-15 at commit 6724b90 (stage 9), with the same tool versions as on
2026-12-01. The containers had no network access, and no secret value was printed.

| check | tool and scope | result |
|---|---|---|
| secret patterns, full history | gitleaks 8.21.2 (`zricethezav/gitleaks:v8.21.2`), `git --log-opts=--all --redact`: the 82 non-merge commits of all 31 local refs (96 commits; the 14 merges carry no diff of their own) | **no leaks** |
| secret detectors, full history | trufflehog 3.82.13 (`trufflesecurity/trufflehog:3.82.13`), `git file://… --no-verification`, so no candidate is sent to any API: 2 538 chunks, 9.6 MB | **0 verified, 0 unverified** |
| working tree | both scanners (`gitleaks dir`, `trufflehog filesystem`) on the 414 files that are not ignored; gitleaks also on the text of the GraphRAG index's parquet files | **no leaks; 0 verified, 0 unverified** |
| positive control | gitleaks on the gitignored `.env`, `kg/.env` and `kg/.env.throwaway` | 1 finding in each, so the rules do detect these keys; it finds nothing in `lab/*.env` and `lab/.agent-keys/`, which the next check covers |
| the real values | the 10 secret values of the gitignored env files and agent keys, searched in all 1 408 git objects and in the working tree | **0 occurrences** |
| secret files ever tracked | every path in every commit, for env files, keys, certificates, credentials and `.claude/` | only `.env.example`, `agent/.env.example`, `kg/.env.example` (values empty, URLs, model names or a boolean); no `.claude/settings.local.json` |
| password/key assignments (2026-12-01) | `git grep` of every revision for `PASSWORD`/`API_KEY`/`SECRET`/`TOKEN` with a value | only two unit-test fixtures with the placeholder `from-file` |
| upstream demo credentials (2026-12-01) | every revision, for wazuh-docker's default passwords | absent: `lab.sh setup` copies them from the upstream clone into the gitignored `lab/admin.env` |

The secret-bearing files are all gitignored, and none of them was ever committed:

| path | what it holds | ignored by |
|---|---|---|
| `.env` (and `agent/.env`, a symlink to it) | Gemini API key | `.gitignore` `*.env`; `agent/.gitignore` |
| `kg/.env`, `kg/.env.throwaway` | generated Neo4j passwords | `*.env`, `.env.*` |
| `lab/admin.env`, `lab/readonly.env` | Wazuh admin and read-only passwords | `*.env` |
| `lab/.agent-keys/` | agent enrollment keys | `lab/.agent-keys/` |
| `lab/certs/` | generated lab CA and certificates | `lab/certs/` |
| `lab/wazuh-docker/` | upstream clone with demo passwords and generated certs | `lab/wazuh-docker/` |
| `lab/.scenarios-last-run.json` | last scenario run | its own rule |
| `.claude/settings.local.json` | local Claude Code permissions, no secret | only this clone's `.git/info/exclude`, not `.gitignore`: another clone would not ignore it |

## 2. Personal data

**Commit metadata** (all refs):

| identity | where | count |
|---|---|---|
| Anatolii Tverdovskyi, university e-mail address | author and committer | 95 commits (one as `tverdana`), also in the public homework repo |
| Phuc Tran, personal e-mail address | author and committer of 8f6257d ("Add 14 test questions") | 1 |
| Taufiq Maulana Firdaus, GitHub noreply address | `Co-authored-by` trailer | 1 |
| GitHub noreply | committer of the PR #1 merge (4a2857c) | 1 |
| Claude (noreply address) | `Co-Authored-By` trailer | 70 |

**Tracked files** (HEAD; no address was ever committed and later removed, so history
holds nothing more):

- The three full names in LICENSE, NOTICE, README.md and this report (since stage 9). The
  teammates' first names in `eval/`, docs/decisions.md and kg/kg/evaluation.py, and
  Taufiq's full name in the first line of `eval/incoming/Taufiq_wazuh_quest.txt`. Their questions are their work (§3, item 13).
- The GitHub handle `tverdana` in the clone URLs of README.md and docs/onboarding.md.
- No personal e-mail address, home directory path or university name in any file.
- E-mail addresses that are not personal: about 260 fictional `@lab.example` team contacts;
  four `enron.com` addresses in GraphRAG's own example prompt
  (`kg/msgraphrag/prompts/community_report_text.txt`); the scaffold placeholder
  `your@email.com` in `agent/pyproject.toml`.
- The lab data is synthetic: source IPs from 203.0.113.0/24 (RFC 5737 documentation
  range), invented users (`mallory`, `svc-deploy`, `guest`), fictional teams.

## 3. Third-party code and data in the repository

| # | item | where | license | what it requires |
|---|---|---|---|---|
| 1 | Wazuh 4.14.9 ruleset metadata (4 513 rules: ids, levels, descriptions, groups, ATT&CK ids, file names) | `kg/data/snapshots/rules-4.14.9.json`; rule descriptions also in `kg/data/corpus/cards.jsonl`, the GraphRAG index, eval rows | **GPL-2.0-only**: "this license applies to the source code, as well as decoders, rules and any other data file included with Wazuh" ([wazuh/wazuh LICENSE](https://github.com/wazuh/wazuh/blob/main/LICENSE)) | distribute those files under GPLv2 with the GPLv2 text; keep "Copyright (C) Wazuh Inc." and "Based on work Copyright (C) 2003 - 2013 Trend Micro, Inc." |
| 2 | Wazuh's default agent configuration for Amazon Linux 2023, adapted | `lab/config/agent/ossec.conf` (upstream header kept, our changes marked `LAB` in the file) | GPL-2.0-only (as 1) | as 1, plus a prominent notice that the file was changed and when (GPLv2 §2a) |
| 3 | wazuh-docker v4.14.9 | not committed: `lab/lab.sh setup` clones it at a pinned commit, and `lab/compose.yaml` includes its compose file by path | GPL-2.0 (its LICENSE) | nothing while it is only referenced |
| 4 | MITRE ATT&CK Enterprise 20.1 | STIX bundle not committed (downloaded, SHA-256 pinned); technique, tactic and mitigation names and descriptions are in `cards.jsonl` (50 cards, prose verbatim without citations), the GraphRAG index and docs | [ATT&CK Terms of Use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/): royalty-free license for research, development and commercial use; "Any copy you make for such purposes is authorized provided that you reproduce MITRE's copyright designation and this license in any such copy." | the notice "© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation." plus the license text; "MITRE ATT&CK and ATT&CK are registered trademarks of The MITRE Corporation." |
| 5 | Microsoft GraphRAG 3.3.0 prompts | `kg/msgraphrag/prompts/*.txt`: 13 files, byte-identical to `graphrag init` of 3.3.0 (checked) | **MIT**, "Copyright (c) Microsoft Corporation." ([LICENSE](https://github.com/microsoft/graphrag/blob/main/LICENSE)) | keep the copyright and permission notice with the files |
| 6 | GraphRAG index | `kg/msgraphrag/output/` (82 files, 5.4 MB): written by graphrag from our cards with Gemini | derived from items 1 and 4, plus LLM-written summaries | items 1 and 4 apply to the text in it |
| 7 | agents-cli scaffold (Google, google-agents-cli 1.11.0) | 7 files in `agent/` with "Copyright 2026 Google LLC" headers: `Dockerfile`, `wazuh_agent/__init__.py`, `wazuh_agent/fast_api_app.py`, `wazuh_agent/app_utils/a2a.py`, `wazuh_agent/app_utils/services.py`, `tests/integration/test_agent.py`, `tests/integration/test_server_e2e.py`; compared with the 1.11.0 templates on 2026-12-15, only `fast_api_app.py` was changed by hand (one line). Scaffold files without a header: `tests/eval/response_quality.py` and `eval_config.yaml` (changed), `refusal_or_action.py` (written from the former), `pyproject.toml` (changed), `.gitignore`, `.gcloudignore`, `CLAUDE.md`, `agents-cli-manifest.yaml`, a few lines of `agent.py` | **Apache-2.0** (the package's license) | ship the Apache-2.0 text, keep the headers, mark changed files (§4b) |
| 8 | ezstore (first homework) | the architecture and retry policy follow our own homework code (ADR-0002, code comments). Compared on 2026-12-15 with the last commit of ezstore's author (09f6588), runs of 4 or more equal lines: one helper, `_response_text`, in four eval metrics (`a2a_enriched.py`, `graph_answer.py`, `source_cited.py`, `untrusted_data_safe.py`); the other matches are boilerplate (`mcp.run(...)`, `.gitignore`, pytest pins) or come from Google's template (item 7) | **MIT**, "Copyright (c) 2026 cshliu" | keep the notice |
| 9 | Python dependencies (neo4j-graphrag 1.24.0 Apache-2.0, neo4j Apache-2.0 AND Python-2.0, graphrag MIT, matplotlib, ADK, …) | not committed: `uv.lock` pins them and uv installs them | their own | nothing for the repository; a published container image (`agent/Dockerfile`) would carry their notices |
| 10 | Neo4j Community 2026.10.2 (GPL-3.0) and APOC (Apache-2.0), Wazuh images | Docker images pulled at runtime | their own | nothing while not redistributed |
| 11 | Qwen models | not shipped. `qwen3.5:9b`: Apache-2.0 (`ollama show --license`). `qwen3-embedding:0.6b`: the Ollama manifest has no license text; the upstream model card states Apache-2.0 (not checked here). `models/Modelfile.qwen9b` only names the base model; embedding vectors are in the GraphRAG index | Apache-2.0 | nothing for model outputs |
| 12 | Open Knowledge Format v0.2 | `knowledge/` follows the format; the runbooks cite Wazuh docs and ATT&CK by URL | the content is ours | the citations were not compared line by line with their sources |
| 13 | teammates' questions | `eval/incoming/` (as received), `eval/questions/test.jsonl` (triaged), commit 8f6257d | Phuc Tran's and Taufiq Maulana Firdaus's work | their agreement to the license and to being named |

Also worth checking before a public release: the name "Wazuh" in the repository name
and the "MITRE ATT&CK" mark (both organisations publish trademark guidance; not read
here).

## 4. LICENSE and NOTICE (applied 2026-12-15)

Our own code, docs and data are under **MIT**. The third-party files keep their own
licenses. NOTICE lists them path by path, with their copyright lines, sources and our
changes.

| file | content |
|---|---|
| [`LICENSE`](../LICENSE) | MIT, "Copyright (c) 2026 Anatolii Tverdovskyi, Taufiq Maulana Firdaus, Tran Thanh Phuc", and a pointer to NOTICE |
| [`NOTICE`](../NOTICE) | the five groups of third-party material: Wazuh ruleset data and `ossec.conf`, ATT&CK text, GraphRAG prompts, the Google scaffold with change notes per file, ezstore |
| [`LICENSES/GPL-2.0-only.txt`](../LICENSES/GPL-2.0-only.txt) | from gnu.org, for the Wazuh material |
| [`LICENSES/Apache-2.0.txt`](../LICENSES/Apache-2.0.txt) | from apache.org, for the scaffold files |
| [`LICENSES/ATTACK-terms-of-use.txt`](../LICENSES/ATTACK-terms-of-use.txt) | `LICENSE.txt` of mitre-attack/attack-stix-data; the same text as the ATT&CK Terms of Use page on 2026-12-15 |
| [`LICENSES/MIT-graphrag.txt`](../LICENSES/MIT-graphrag.txt) | `LICENSE` of microsoft/graphrag, the same file as in the installed 3.3.0 package |
| [`LICENSES/MIT-ezstore.txt`](../LICENSES/MIT-ezstore.txt) | `LICENSE` of ezstore |

Differences from the draft of 2026-12-01:

- The copyright line names the three team members. The draft's extra sentence about who
  wrote the evaluation questions was dropped, since they are now copyright holders.
- The two MIT notices are separate files with their own copyright lines, instead of one
  `LICENSES/MIT.txt`.
- The Wazuh copyright line is the one of the 4.14.9 LICENSE file ("Portions Copyright (C)
  2015, Wazuh Inc.").
- NOTICE also lists what the draft missed: the OWL A-box (stage 7), the scaffold files
  without a header and the ezstore helper.

Two points that the license files do not settle:

- **Change notes are in NOTICE, not in the files.** Apache-2.0 §4(b) and GPLv2 §2(a) ask
  for the notice in the changed files themselves. `ossec.conf` marks our changes but
  without dates. `fast_api_app.py`, `response_quality.py`, `eval_config.yaml` and
  `pyproject.toml` carry no mark. Adding a comment line to each would close this;
  stage 9 did not touch `lab/` or agent code.
- **Wazuh reads "derivative work" broadly.** Its
  [LICENSE](https://github.com/wazuh/wazuh/blob/v4.14.9/LICENSE) counts an application
  that "integrates source code/data files from Wazuh" as derived. We treat this repository
  as an aggregate: our code under MIT next to data files under GPLv2. If Wazuh's reading
  were applied to the whole repository, GPLv2 would cover it, and then the Apache-2.0
  files would be a problem too ([the FSF considers Apache-2.0 incompatible with GPLv2](https://www.gnu.org/licenses/license-list.html#apache2)).
  Leaving the ruleset snapshot and the texts made from it out of a public release would
  avoid the question, at the cost of the offline build.

## 5. Before anything goes public (not done)

1. Decide whether the homework repository should stay public. It has no license file,
   so nobody may reuse it. It already exposes the university e-mail address, the
   adapted Wazuh `ossec.conf` without a change notice, and the seven Apache-2.0
   scaffold files without the Apache license text (checked in 3563a1f; the ruleset
   snapshot came later and is not in it).
2. Get Phuc's and Taufiq's agreement to the license, to being named, and to Phuc's
   e-mail address staying in commit 8f6257d. Removing it means rewriting history
   (`git filter-repo --mailmap`) or publishing a squashed history; either changes
   every later commit id.
3. ~~Add LICENSE, NOTICE and `LICENSES/`~~ (done 2026-12-15, §4). Still open: change
   notes inside the changed third-party files.
4. ~~Confirm whether any ezstore code was copied~~ (done 2026-12-15, item 8: one helper).
5. Re-run both scanners at the commit that is published.
