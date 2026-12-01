# Open-source readiness (report, 2026-12-01)

A report only. Nothing was published, no history was rewritten, and no LICENSE or
NOTICE file was added. The drafts in §4 are proposals. This is a technical inventory,
not legal advice.

**One repository is already public:** `tverdana/wazuh-assistant`, the homework
(GitHub visibility *public*, `main` at 3563a1f of 2026-10-25, no license file). Its
history is an ancestor of this repository's `main`, so everything below about the
homework commits applies to it today. The final project is `tverdana/wazuh-graphrag`
(private).

## 1. Secrets

| check | tool and scope | result |
|---|---|---|
| secret patterns, full history | gitleaks 8.21.2 (`zricethezav/gitleaks:v8.21.2`), `git --log-opts=--all --redact`: the 67 non-merge commits of all 26 local refs (78 commits; the 11 merges carry no diff of their own) | **no leaks** |
| secret detectors, full history | trufflehog 3.82.13 (`trufflesecurity/trufflehog:3.82.13`), `git file://… --no-verification`, so no candidate is sent to any API: 2 313 chunks, 8.4 MB | **0 verified, 0 unverified** |
| password/key assignments | `git grep` of every revision for `PASSWORD`/`API_KEY`/`SECRET`/`TOKEN` with a value | only two unit-test fixtures with the placeholder `from-file` |
| upstream demo credentials | every revision, for wazuh-docker's default passwords | absent: `lab.sh setup` copies them from the upstream clone into the gitignored `lab/admin.env` |
| secret files ever tracked | every path in every commit | only `.env.example`, `agent/.env.example`, `kg/.env.example` (values empty, URLs, model names or a boolean) |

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

## 2. Personal data

**Commit metadata** (all refs):

| identity | where | count |
|---|---|---|
| Anatolii Tverdovskyi, university e-mail address | author and committer | 77 commits (one as `tverdana`), also in the public homework repo |
| Phuc Tran, personal e-mail address | author and committer of 8f6257d ("Add 14 test questions") | 1 |
| Taufiq Maulana Firdaus, GitHub noreply address | `Co-authored-by` trailer | 1 |
| GitHub noreply | committer of the PR #1 merge (4a2857c) | 1 |
| Claude (noreply address) | `Co-Authored-By` trailer | 68 |

**Tracked files** (HEAD; no address was ever committed and later removed, so history
holds nothing more):

- The teammates' names: "Taufiq" in 6 files, including `eval/incoming/Taufiq_wazuh_quest.txt`
  (first line: his full name); "Phuc" in 4 (TRIAGE.md, test.jsonl notes, decisions.md,
  REVIEW.md). Their questions are their work (§3, item 13).
- The GitHub handle `tverdana` in the clone URLs of README.md and docs/onboarding.md.
- No personal e-mail address, home directory path or university name in any file.
- E-mail addresses that are not personal: 249 fictional `@lab.example` team contacts;
  four `enron.com` addresses in GraphRAG's own example prompt
  (`kg/msgraphrag/prompts/community_report_text.txt`); the scaffold placeholder
  `your@email.com` in `agent/pyproject.toml`.
- The lab data is synthetic: source IPs from 203.0.113.0/24 (RFC 5737 documentation
  range), invented users (`mallory`, `svc-deploy`, `guest`), fictional teams.

## 3. Third-party code and data in the repository

| # | item | where | license | what it requires |
|---|---|---|---|---|
| 1 | Wazuh 4.14.9 ruleset metadata (4 513 rules: ids, levels, descriptions, groups, ATT&CK ids, file names) | `kg/data/snapshots/rules-4.14.9.json`; rule descriptions also in `kg/data/corpus/cards.jsonl`, the GraphRAG index, eval rows | **GPL-2.0-only**: "this license applies to the source code, as well as decoders, rules and any other data file included with Wazuh" ([wazuh/wazuh LICENSE](https://github.com/wazuh/wazuh/blob/main/LICENSE)) | distribute those files under GPLv2 with the GPLv2 text; keep "Copyright (C) Wazuh Inc." and "Based on work Copyright (C) 2003 - 2013 Trend Micro, Inc." |
| 2 | Wazuh's default agent configuration for Amazon Linux 2023, adapted | `lab/config/agent/ossec.conf` (upstream header kept) | GPL-2.0-only (as 1) | as 1, plus a prominent notice that the file was changed and when (GPLv2 §2a) |
| 3 | wazuh-docker v4.14.9 | not committed: `lab/lab.sh setup` clones it at a pinned commit, and `lab/compose.yaml` includes its compose file by path | GPL-2.0 (its LICENSE) | nothing while it is only referenced |
| 4 | MITRE ATT&CK Enterprise 20.1 | STIX bundle not committed (downloaded, SHA-256 pinned); technique, tactic and mitigation names and descriptions are in `cards.jsonl` (50 cards, prose verbatim without citations), the GraphRAG index and docs | [ATT&CK Terms of Use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/): royalty-free license for research, development and commercial use; "Any copy you make for such purposes is authorized provided that you reproduce MITRE's copyright designation and this license in any such copy." | the notice "© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation." plus the license text; "MITRE ATT&CK and ATT&CK are registered trademarks of The MITRE Corporation." |
| 5 | Microsoft GraphRAG 3.3.0 prompts | `kg/msgraphrag/prompts/*.txt`: 13 files, byte-identical to `graphrag init` of 3.3.0 (checked) | **MIT**, "Copyright (c) Microsoft Corporation." ([LICENSE](https://github.com/microsoft/graphrag/blob/main/LICENSE)) | keep the copyright and permission notice with the files |
| 6 | GraphRAG index | `kg/msgraphrag/output/` (82 files, 5.4 MB): written by graphrag from our cards with Gemini | derived from items 1 and 4, plus LLM-written summaries | items 1 and 4 apply to the text in it |
| 7 | agents-cli scaffold (Google) | 7 files in `agent/` with "Copyright 2026 Google LLC" Apache-2.0 headers: `Dockerfile`, `wazuh_agent/__init__.py`, `wazuh_agent/fast_api_app.py`, `wazuh_agent/app_utils/a2a.py`, `wazuh_agent/app_utils/services.py`, `tests/integration/test_agent.py`, `tests/integration/test_server_e2e.py` | **Apache-2.0** | ship the Apache-2.0 text, keep the headers, mark changed files (§4b) |
| 8 | ezstore (first homework) | this repo reuses its architecture and retry policy (ADR-0002, code comments) | **MIT**, "Copyright (c) 2026 cshliu" | if any code was copied, keep that notice. Not determined here; the NOTICE draft includes it to be safe |
| 9 | Python dependencies (neo4j-graphrag 1.24.0 Apache-2.0, neo4j Apache-2.0 AND Python-2.0, graphrag MIT, matplotlib, ADK, …) | not committed: `uv.lock` pins them and uv installs them | their own | nothing for the repository; a published container image (`agent/Dockerfile`) would carry their notices |
| 10 | Neo4j Community 2026.10.2 (GPL-3.0) and APOC (Apache-2.0), Wazuh images | Docker images pulled at runtime | their own | nothing while not redistributed |
| 11 | Qwen models | not shipped. `qwen3.5:9b`: Apache-2.0 (`ollama show --license`). `qwen3-embedding:0.6b`: the Ollama manifest has no license text; the upstream model card states Apache-2.0 (not checked here). `models/Modelfile.qwen9b` only names the base model; embedding vectors are in the GraphRAG index | Apache-2.0 | nothing for model outputs |
| 12 | Open Knowledge Format v0.2 | `knowledge/` follows the format; the runbooks cite Wazuh docs and ATT&CK by URL | the content is ours | the citations were not compared line by line with their sources |
| 13 | teammates' questions | `eval/incoming/` (as received), `eval/questions/test.jsonl` (triaged), commit 8f6257d | Phuc Tran's and Taufiq Maulana Firdaus's work | their agreement to the license and to being named |

Also worth checking before a public release: the name "Wazuh" in the repository name
and the "MITRE ATT&CK" mark (both organisations publish trademark guidance; not read
here).

## 4. Proposal: LICENSE and NOTICE

**Proposal.** Put our own code, docs and data under **MIT**: it is compatible with the
GPLv2 and Apache-2.0 files the repository already contains, and it matches ezstore. The
repository then becomes an aggregate in which each third-party file keeps its own
license: the Wazuh-derived files under GPLv2, the scaffold files under Apache-2.0, the
GraphRAG prompts under MIT (Microsoft), and the ATT&CK text under MITRE's terms. Ship the
full license texts in a `LICENSES/` directory (as in the REUSE specification:
`LICENSES/MIT.txt`, `LICENSES/GPL-2.0-only.txt`, `LICENSES/Apache-2.0.txt`), and record
per file in NOTICE which license applies.

**a. `LICENSE` (draft)**

```text
MIT License

Copyright (c) 2026 Anatolii Tverdovskyi and the wazuh-assistant contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

Files listed in NOTICE are third-party material under their own licenses.
```

**b. `NOTICE` (draft)**

```text
wazuh-assistant
Copyright (c) 2026 Anatolii Tverdovskyi and the wazuh-assistant contributors.
Evaluation questions in eval/incoming/ and eval/questions/test.jsonl were written
by Phuc Tran and Taufiq Maulana Firdaus.

Unless listed below, files are under the MIT License (LICENSE).

1. Wazuh ruleset data and configuration (GPL-2.0-only, LICENSES/GPL-2.0-only.txt)
   kg/data/snapshots/rules-4.14.9.json (rule metadata exported from a Wazuh 4.14.9
   manager), the rule descriptions in kg/data/corpus/cards.jsonl and in
   kg/msgraphrag/output/, and lab/config/agent/ossec.conf (adapted from Wazuh's
   default agent configuration; changed for the lab, 2026).
   Portions Copyright (C) Wazuh Inc.
   Based on work Copyright (C) 2003 - 2013 Trend Micro, Inc.

2. MITRE ATT&CK (ATT&CK Terms of Use)
   Technique, tactic and mitigation names and descriptions from ATT&CK Enterprise
   20.1 in kg/data/corpus/cards.jsonl, kg/msgraphrag/output/ and docs.
   © 2026 The MITRE Corporation. This work is reproduced and distributed with the
   permission of The MITRE Corporation.
   [the full text of the ATT&CK Terms of Use]
   MITRE ATT&CK and ATT&CK are registered trademarks of The MITRE Corporation.

3. Microsoft GraphRAG prompts (MIT)
   kg/msgraphrag/prompts/*.txt, unchanged from graphrag 3.3.0.
   Copyright (c) Microsoft Corporation.
   [the MIT permission notice of microsoft/graphrag]

4. Google agents-cli scaffold (Apache-2.0, LICENSES/Apache-2.0.txt)
   The files in agent/ that carry "Copyright 2026 Google LLC" headers, modified for
   this project.

5. ezstore (MIT), if code was adapted from it
   Copyright (c) 2026 cshliu
```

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
3. Add LICENSE, NOTICE and `LICENSES/`, and add change notes to `ossec.conf` and the
   seven scaffold files.
4. Confirm whether any ezstore code was copied (item 8).
5. Re-run both scanners at the commit that is published.
