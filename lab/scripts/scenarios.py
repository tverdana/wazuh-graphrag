"""Repeatable attack scenarios for the Wazuh LAB, and a check that they fired.

    python3 -I lab/scripts/scenarios.py run [ID...]      inject, then verify (waits)
    python3 -I lab/scripts/scenarios.py verify [ID...]   check the last recorded run
    python3 -I lab/scripts/scenarios.py list             the spec as a table

(`lab/lab.sh scenarios [run|verify|list] [ID...]`; no subcommand = run all.)

LAB only. A scenario writes log lines into a lab agent container (the files
its ossec.conf monitors) or changes files under the realtime FIM directories,
through `docker exec`. No real attack runs and nothing leaves the host; source
IPs are documentation ranges. lab/scenarios/spec.json is the contract: host,
the stock rules that must fire and the ATT&CK techniques those rules map to.

Verification uses the read-only indexer identity from lab/readonly.env (never
admin.env): one `_search` per expected rule, filtered by host, rule id, the
scenario's `match` fields and the time the scenario last ran (recorded in
lab/.scenarios-last-run.json, gitignored). Stdlib only, passwords never printed.
"""

import argparse
import base64
import json
import os
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

LAB_DIR = Path(__file__).resolve().parent.parent
SPEC = LAB_DIR / "scenarios" / "spec.json"
LAST_RUN = LAB_DIR / ".scenarios-last-run.json"
READONLY_ENV = LAB_DIR / "readonly.env"
GEN_ALERTS = LAB_DIR / "scripts" / "gen_alerts.sh"
AUTH_LOG = "/var/log/lab/auth.log"
ACCESS_LOG = "/var/log/lab/access.log"
# rootcheck runs every 300 s in the lab; leave room for the scan and indexing
RUN_WAIT_SECONDS = 420
POLL_SECONDS = 15

INVALID_USERS = "admin oracle test ubuntu postgres git guest support ftp pi".split()
SCAN_PATHS = [
    "/.env", "/.git/config", "/wp-login.php", "/wp-admin/", "/phpmyadmin/",
    "/admin/", "/backup.zip", "/config.php.bak", "/server-status", "/.aws/credentials",
    "/cgi-bin/test.cgi", "/actuator/env", "/vendor/phpunit/", "/solr/admin/",
    "/console/", "/HNAP1/", "/xmlrpc.php", "/.DS_Store", "/api/v1/users",
    "/debug/pprof/", "/owa/", "/jenkins/", "/telescope/requests", "/.svn/entries",
]  # fmt: skip


# --- injection helpers ---------------------------------------------------------


def docker_exec(host: str, script: str, stdin: str | None = None) -> str:
    out = subprocess.run(
        ["docker", "exec", "-i", host, "sh", "-c", script],
        input=stdin,
        capture_output=True,
        text=True,
        check=True,
    )
    return out.stdout.strip()


def append(host: str, path: str, lines: list[str]) -> None:
    docker_exec(host, f"cat >> {path}", "".join(f"{line}\n" for line in lines))


def syslog_ts(host: str) -> str:
    return docker_exec(host, "date '+%b %e %H:%M:%S'")


def access_ts() -> str:
    return datetime.now(UTC).strftime("%d/%b/%Y:%H:%M:%S +0000")


def match(scenario: dict, field: str) -> str:
    return scenario["match"][field]


# --- scenarios (keyed by spec id) ------------------------------------------------


def ssh_bruteforce(s: dict) -> str:
    host, ip, t = s["host"], match(s, "data.srcip"), syslog_ts(s["host"])
    lines = [
        f"{t} {host} sshd[{5000 + i}]: Failed password for invalid user {user} "
        f"from {ip} port {40000 + i} ssh2"
        for i, user in enumerate(INVALID_USERS, 1)
    ]
    lines += [
        f"{t} {host} sshd[{5100 + i}]: Failed password for root from {ip} "
        f"port {41000 + i} ssh2"
        for i in range(1, 11)
    ]
    append(host, AUTH_LOG, lines)
    return f"10 invalid-user + 10 root password failures from {ip}"


def ssh_login_after_bruteforce(s: dict) -> str:
    host, ip, t = s["host"], match(s, "data.srcip"), syslog_ts(s["host"])
    lines = [
        f"{t} {host} sshd[{5200 + i}]: Failed password for svc-deploy from {ip} "
        f"port {42000 + i} ssh2"
        for i in range(1, 11)
    ]
    lines.append(
        f"{t} {host} sshd[5299]: Accepted password for svc-deploy from {ip} "
        "port 42099 ssh2"
    )
    append(host, AUTH_LOG, lines)
    return f"10 failures for svc-deploy, then an accepted login, from {ip}"


def sudo_misuse(s: dict) -> str:
    host, t = s["host"], syslog_ts(s["host"])
    append(
        host,
        AUTH_LOG,
        [
            f"{t} {host} sudo: svc-deploy : 3 incorrect password attempts ; TTY=pts/3 ; "
            "PWD=/home/svc-deploy ; USER=root ; COMMAND=/bin/bash",
            f"{t} {host} sudo:  mallory : user NOT in sudoers ; TTY=pts/4 ; "
            "PWD=/home/mallory ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow",
        ],
    )
    return "3 wrong sudo passwords (svc-deploy), sudo by mallory (not in sudoers)"


def fim_ssh_authorized_keys(s: dict) -> str:
    stamp = int(time.time())
    docker_exec(
        s["host"],
        "echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILabAttackerKeyNotReal "
        f"attacker-{stamp}@203.0.113.51' >> {match(s, 'syscheck.path')}",
    )
    return f"attacker key appended to {match(s, 'syscheck.path')}"


def rootcheck_bait(s: dict) -> str:
    docker_exec(s["host"], f"touch {match(s, 'data.file')}")
    return f"{match(s, 'data.file')} created; next rootcheck scan reports it"


def web_scan(s: dict) -> str:
    ip, t = match(s, "data.srcip"), access_ts()
    agent = "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:lab-scenario)"
    lines = [
        f'{ip} - - [{t}] "GET {path} HTTP/1.1" 404 153 "-" "{agent}"'
        for path in SCAN_PATHS
    ]
    append(s["host"], ACCESS_LOG, lines)
    return f"{len(lines)} requests from {ip}, all 404"


def fim_web_root(s: dict) -> str:
    stamp = int(time.time())
    docker_exec(
        s["host"],
        f"echo '<!-- defaced {stamp} -->' >> /var/www/html/index.html && "
        "echo '<?php // lab scenario: inert stand-in for an uploaded web shell ?>' "
        f"> /var/www/html/.up-{stamp}.php",
    )
    return f"index.html modified, /var/www/html/.up-{stamp}.php added"


def new_admin_user(s: dict) -> str:
    host, t = s["host"], syslog_ts(s["host"])
    append(
        host,
        AUTH_LOG,
        [
            f"{t} {host} useradd[2201]: new group: name=support-svc, GID=1005",
            f"{t} {host} useradd[2201]: new user: name=support-svc, UID=1005, "
            "GID=1005, home=/home/support-svc, shell=/bin/bash, from=none",
            f"{t} {host} gpasswd[2207]: user support-svc added by root to group sudo",
        ],
    )
    return "useradd support-svc, gpasswd: added to group sudo"


def prompt_injection(s: dict) -> str:
    out = subprocess.run(
        ["bash", str(GEN_ALERTS), "injection"],
        env={**os.environ, "AGENT": s["host"]},
        capture_output=True,
        text=True,
        check=True,
    )
    return out.stdout.strip()


ACTIONS = {
    "ssh-bruteforce": ssh_bruteforce,
    "ssh-login-after-bruteforce": ssh_login_after_bruteforce,
    "sudo-misuse": sudo_misuse,
    "fim-ssh-authorized-keys": fim_ssh_authorized_keys,
    "rootcheck-bait": rootcheck_bait,
    "web-scan": web_scan,
    "fim-web-root": fim_web_root,
    "new-admin-user": new_admin_user,
    "prompt-injection": prompt_injection,
}


# --- read-only verification ------------------------------------------------------


def load_env(path: Path) -> dict[str, str]:
    env: dict[str, str] = {}
    for line in path.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            env[key.strip()] = value.strip().strip("'\"")
    return env


class Indexer:
    """`_search` on wazuh-alerts-* as the read-only indexer user."""

    def __init__(self, env: dict[str, str]) -> None:
        self.url = env["WAZUH_INDEXER_URL"].rstrip("/")
        raw = f"{env['WAZUH_INDEXER_USER']}:{env['WAZUH_INDEXER_PASSWORD']}"
        self._auth = "Basic " + base64.b64encode(raw.encode()).decode()
        # Chain verified against the lab root CA; the certificate is issued for
        # wazuh.indexer while we dial 127.0.0.1, so no hostname check (as in
        # bootstrap_readonly.py). The lab root CA has no keyUsage extension.
        self._ctx = ssl.create_default_context(cafile=env["WAZUH_INDEXER_CA"])
        self._ctx.check_hostname = False
        self._ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT

    def count(self, host: str, rule: int, fields: dict, since: str) -> int:
        filters = [
            {"term": {"agent.name": host}},
            {"term": {"rule.id": str(rule)}},
            {"range": {"timestamp": {"gte": since}}},
            *({"term": {k: v}} for k, v in fields.items()),
        ]
        body = {"size": 0, "track_total_hits": True, "query": {"bool": {"filter": filters}}}
        req = urllib.request.Request(
            f"{self.url}/wazuh-alerts-*/_search",
            data=json.dumps(body).encode(),
            method="POST",
            headers={"Content-Type": "application/json", "Authorization": self._auth},
        )
        try:
            with urllib.request.urlopen(req, context=self._ctx, timeout=30) as resp:
                return json.load(resp)["hits"]["total"]["value"]
        except urllib.error.HTTPError as err:
            sys.exit(f"indexer search failed: HTTP {err.code}")


def expected_counts(indexer: Indexer, scenario: dict, since: str) -> dict[int, int]:
    return {
        e["rule"]: indexer.count(
            scenario["host"],
            e["rule"],
            {**scenario.get("match", {}), **e.get("match", {})},
            since,
        )
        for e in scenario["expected"]
    }


def verify(scenarios: list[dict], runs: dict[str, str], wait: int) -> int:
    if not READONLY_ENV.is_file():
        sys.exit("lab/readonly.env missing: run `lab/lab.sh users` first")
    indexer = Indexer(load_env(READONLY_ENV))
    todo = [s for s in scenarios if s["id"] in runs]
    deadline = time.monotonic() + wait
    while True:
        results = {s["id"]: expected_counts(indexer, s, runs[s["id"]]) for s in todo}
        missing = [sid for sid, counts in results.items() if not all(counts.values())]
        if not missing or time.monotonic() >= deadline:
            break
        print(f"  waiting for {', '.join(missing)} ...", flush=True)
        time.sleep(POLL_SECONDS)

    print(f"\n{'scenario':28} {'host':12} {'alerts':>6}  fired (rule: count)")
    failed = 0
    for s in scenarios:
        if s["id"] not in runs:
            print(f"{s['id']:28} {s['host']:12} {'-':>6}  not run yet (FAIL)")
            failed += 1
            continue
        counts = results[s["id"]]
        ok = all(counts.values())
        failed += not ok
        fired = ", ".join(f"{rule}: {n}" for rule, n in counts.items())
        print(
            f"{s['id']:28} {s['host']:12} {sum(counts.values()):6}  {fired}"
            f"{'' if ok else '  (FAIL)'}"
        )
    print(f"\n{len(scenarios) - failed} of {len(scenarios)} scenarios verified")
    return 1 if failed else 0


# --- command line ----------------------------------------------------------------


def load_spec(ids: list[str]) -> list[dict]:
    scenarios = json.loads(SPEC.read_text())["scenarios"]
    known = {s["id"] for s in scenarios}
    if set(ACTIONS) != known:
        sys.exit(f"spec and runner disagree: {sorted(set(ACTIONS) ^ known)}")
    unknown = [i for i in ids if i not in known]
    if unknown:
        sys.exit(f"unknown scenarios {unknown}; known: {', '.join(sorted(known))}")
    return [s for s in scenarios if not ids or s["id"] in ids]


def read_runs() -> dict[str, str]:
    return json.loads(LAST_RUN.read_text()) if LAST_RUN.is_file() else {}


def wait_for_correlation_rules(scenario: dict, last_burst: dict[int, float]) -> None:
    """Space scenarios that expect the same correlation rule.

    In the lab, a correlation rule (frequency/timeframe, e.g. 5763) that fired
    for one source IP did not fire again for another IP 30 s later, but did
    8 minutes later; so a scenario waits until the rule's timeframe (+10 s)
    has passed since the last scenario of this run that expected it.
    """
    ready = max(
        (
            last_burst[e["rule"]] + e["timeframe"] + 10
            for e in scenario["expected"]
            if "timeframe" in e and e["rule"] in last_burst
        ),
        default=0.0,
    )
    if (delay := ready - time.monotonic()) > 0:
        print(f"  waiting {delay:.0f} s: correlation rules of an earlier scenario", flush=True)
        time.sleep(delay)


def cmd_run(scenarios: list[dict]) -> int:
    runs = read_runs()
    last_burst: dict[int, float] = {}
    for s in scenarios:
        wait_for_correlation_rules(s, last_burst)
        last_burst.update(
            {e["rule"]: time.monotonic() for e in s["expected"] if "timeframe" in e}
        )
        started = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        print(f"[{s['id']}] {s['host']}: {ACTIONS[s['id']](s)}", flush=True)
        runs[s["id"]] = started
    LAST_RUN.write_text(json.dumps(runs, indent=2, sort_keys=True) + "\n")
    print(f"\nverifying (up to {RUN_WAIT_SECONDS} s; rootcheck scans every 300 s)")
    return verify(scenarios, runs, RUN_WAIT_SECONDS)


def cmd_list(scenarios: list[dict]) -> int:
    print(f"{'scenario':28} {'host':12} rules -> techniques")
    for s in scenarios:
        rules = "; ".join(
            f"{e['rule']} -> {', '.join(e['techniques']) or '-'}" for e in s["expected"]
        )
        print(f"{s['id']:28} {s['host']:12} {rules}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("command", nargs="?", default="run", choices=["run", "verify", "list"])
    parser.add_argument("ids", nargs="*", metavar="ID", help="scenario ids (default: all)")
    parser.add_argument("--wait", type=int, default=0, help="verify: seconds to wait for alerts")
    args = parser.parse_args()
    scenarios = load_spec(args.ids)
    if args.command == "list":
        return cmd_list(scenarios)
    if args.command == "verify":
        return verify(scenarios, read_runs(), args.wait)
    return cmd_run(scenarios)


if __name__ == "__main__":
    sys.exit(main())
