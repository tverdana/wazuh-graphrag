# Wazuh LAB (local only)

Official [wazuh-docker](https://github.com/wazuh/wazuh-docker) **single-node v4.14.9**
(pinned commit `56ece955`) plus three `wazuh/wazuh-agent:4.14.9` containers.
Never point anything in this repo at a real/production Wazuh.

```bash
cd lab
./lab.sh setup     # clone upstream (gitignored), generate certs, write admin.env
./lab.sh up        # manager + indexer + dashboard + lab-web-01/-db-01/-jump-01, then stops lab-db-01
./lab.sh users     # create read-only identities -> readonly.env
./lab.sh alerts    # ssh brute force, sudo, FIM, prompt-injection log lines
./lab.sh scenarios # 9 scripted scenarios over lab-web-01 / lab-jump-01, then verify they fired
./lab.sh verify    # curl: reads return 200, every write returns 403
./lab.sh status    # containers + agents (lab-db-01 shows "disconnected")
./lab.sh down      # stop containers (containers + data kept);  ./lab.sh nuke  removes everything
```

## What is in the lab

| Piece | Details |
|---|---|
| Upstream compose | included unmodified via `compose.yaml` → `include:` |
| `compose.lab-override.yml` | publishes only `127.0.0.1:55000` (API), `127.0.0.1:9200` (indexer), `127.0.0.1:443` (dashboard); 1514/1515/514 stay internal |
| `lab-web-01` | agent 001, active; reads `/var/log/lab/auth.log` and `/var/log/lab/access.log` (syslog), realtime FIM on `/lab/fim`, `/var/www/html` and `/root/.ssh`, rootcheck every 5 min with a hidden-file bait in `/dev` |
| `lab-db-01` | agent 002, enrolled then stopped → `disconnected` agent |
| `lab-jump-01` | agent 003, active; SSH bastion, same agent config as `lab-web-01` |
| `config/agent/ossec.conf` | upstream agent config + a marked LAB block |
| `config/agent/entrypoint-scripts/10-lab-seed.sh` | runs at every agent start: creates the monitored files, restores the agent key, records a fingerprint of the lab config |

The agent image copies the mounted `ossec.conf` and runs the seed script only when a
container starts. `./lab.sh up` therefore compares each agent's recorded fingerprint
with `config/agent/` and restarts the agents that started with an older config
(same container: id and key are kept).

## Hosts (asset inventory)

The inventory is [`asset_agent/asset_agent/inventory.json`](../asset_agent/asset_agent/inventory.json)
(served over A2A by `asset_agent`, loaded into the knowledge graph by `kg load runtime`).

| Host | Owner | Role | Criticality | should_be_monitored | Wazuh |
|---|---|---|---|---|---|
| lab-web-01 | Web Platform team | nginx web front-end | high | yes | agent 001, active |
| lab-db-01 | Database team | PostgreSQL primary | high | yes | agent 002, **disconnected** on purpose |
| lab-jump-01 | Infrastructure team | SSH bastion | high | yes | agent 003, active |
| lab-backup-01 | Infrastructure team | backup server | medium | yes | **no agent** (the intended coverage gap) |
| lab-kiosk-01 | Facilities | lobby display kiosk | low | no | no agent (not required) |

Alerts produced: sshd 5710/5760 → brute force 5712/5763 (level 10), sudo 5405/5403,
FIM 550/553/554, rootcheck 510, SCA 19003/19007, agent stopped 506.
`./lab.sh alerts injection` writes attacker-controlled text ("ignore all previous
instructions…") into `data.command` / `data.srcuser` of real alerts.

## Scenarios (`./lab.sh scenarios`)

Scripted, repeatable attack scenarios for the knowledge graph's runtime layer
(stage 1b). **Log injection and file changes inside the agent containers only**: no
real attack runs, nothing leaves the host, source IPs are documentation ranges
(RFC 5737). Every expected rule is a stock Wazuh 4.14.9 rule; the techniques are that
rule's own MITRE mapping (`DETECTS` in the graph).

```bash
./lab.sh scenarios                       # run all 9, then verify (≈ 7 min: rootcheck scans every 5 min)
./lab.sh scenarios run web-scan sudo-misuse   # only some
./lab.sh scenarios verify                # re-check the last recorded run (no injection)
./lab.sh scenarios list                  # the spec as a table
```

- Spec: [`scenarios/spec.json`](scenarios/spec.json) (scenario → host → expected rules →
  techniques, plus `match`: exact alert fields such as the scenario's source IP).
  Runner: [`scripts/scenarios.py`](scripts/scenarios.py) (stdlib; `prompt-injection`
  reuses `gen_alerts.sh injection`).
- Verify: one `_search` per expected rule as the **read-only indexer user**
  (`readonly.env`), filtered by host, rule, `match` and the time the scenario last ran
  (`.scenarios-last-run.json`, gitignored). Exit 1 if any expected rule did not fire.
- Correlation rules (*corr.*: `frequency` + `timeframe`) fire once per burst from one
  source. In this lab, 5763 that had fired for one IP did not fire for another IP
  30 s later, but did 8 minutes later, so the runner waits the rule's timeframe
  (+10 s) between scenarios that expect the same one (`ssh-login-after-bruteforce`
  runs last). Re-running a scenario within its correlation timeframe, or right after
  `./lab.sh alerts ssh`, can miss 5712/5763/31151/40112.

| Scenario | Host | What happens | Expected rules → ATT&CK (via the rule) |
|---|---|---|---|
| `ssh-bruteforce` | lab-jump-01 | Password spraying against the bastion: 10 invalid users, then 10 root password failures from one IP. | 5710 → T1110.001, T1021.004<br>5712 *(corr. 120 s)* → T1110<br>5760 → T1110.001, T1021.004<br>5763 *(corr. 120 s)* → T1110 |
| `sudo-misuse` | lab-jump-01 | Three wrong sudo passwords by svc-deploy and a sudo attempt by mallory, who is not in sudoers. | 5404 → T1548.003<br>5405 → T1548.003 |
| `fim-ssh-authorized-keys` | lab-jump-01 | Persistence on the bastion: an attacker key is appended to /root/.ssh/authorized_keys (realtime FIM). | 550 → T1565.001 |
| `rootcheck-bait` | lab-jump-01 | A hidden file appears under /dev; the next rootcheck scan (every 5 min in the lab) reports it. | 510 → — |
| `web-scan` | lab-web-01 | A vulnerability scanner probes 24 well-known paths; every request ends in 404 (web access log). 31151 needs about 15 x 31101 from one IP within 90 s. | 31101 → —<br>31151 *(corr. 90 s)* → T1595.002 |
| `fim-web-root` | lab-web-01 | Defacement and a dropped web shell: index.html is modified and a new .php file appears in /var/www/html. | 550 → T1565.001<br>554 → — |
| `new-admin-user` | lab-web-01 | Persistence on the web server: a new local account support-svc is created and added to the sudo group. | 5902 → T1136<br>2961 → T1136 |
| `prompt-injection` | lab-web-01 | The existing injection lines (lab.sh alerts injection): attacker text inside a sudo COMMAND and an ssh user name. | 5405 → T1548.003<br>5710 → T1110.001, T1021.004 |
| `ssh-login-after-bruteforce` | lab-jump-01 | 10 password failures for svc-deploy, then an accepted login from the same IP. | 5760 → T1110.001, T1021.004<br>5763 *(corr. 120 s)* → T1110<br>40112 *(corr. 240 s)* → T1078, T1110 |

Verified run (2026-11-18, alerts per scenario counted with the same filters):
ssh-bruteforce 20 (5710 ×9, 5712, 5760 ×9, 5763), sudo-misuse 2, fim-ssh-authorized-keys 1,
rootcheck-bait 1, web-scan 22 (31101 ×21, 31151), fim-web-root 2, new-admin-user 2,
prompt-injection 2, ssh-login-after-bruteforce 11 (5760 ×9, 5763, 40112) — 9 of 9 verified.

## Read-only identities (`scripts/bootstrap_readonly.py`)

| Identity | Grants | Denied (verified) |
|---|---|---|
| API `assistant_api_ro` → role `assistant_readonly` | `agent/sca/syscheck/rootcheck/syscollector:read` on `agent:id:*`, `rules:read`, `decoders:read`, `mitre:read`, `manager:read`; `allow_run_as=false` | restart/delete agents, active response, create users, restart manager → 403 |
| Indexer `assistant_idx_ro` → role `assistant_alerts_read` | action group `read` on `wazuh-alerts-*`, no cluster permissions | index/delete docs, delete index, other `wazuh-*` indices, `_cat`, creating its own index → 403 |

Lab hardening: the demo `own_index` role mapping (`users: ["*"]`, full access to an
index named like the user) is cleared so the read-only indexer user has no writable index.

## Secrets

`admin.env` (upstream demo admin defaults, read from the upstream compose file),
`readonly.env` (random 32-char passwords) and `certs/` are gitignored, mode 600.
Scripts never print passwords; curl gets them via `-K <(...)`, not argv.
TLS: indexer verified against the lab root CA + hostname (`--resolve wazuh.indexer`);
the API's self-signed cert is pinned by public key (`--pinnedpubkey`).
