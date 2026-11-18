"""Guard for generated Cypher (Text2Cypher): one bounded, read-only query.

Nothing runs before both layers pass:

1. the text, with string literals and comments masked: one statement; no write or
   admin clause (CREATE, MERGE, SET, DELETE, REMOVE, DROP, FOREACH, LOAD CSV, USE,
   SHOW, GRANT, ...); no CALL except a procedure in ALLOWED_PROCEDURES, so no CALL
   subquery and no CALL {...} IN TRANSACTIONS; no apoc.*, dbms.* or gds.*; no
   EXPLAIN / PROFILE / CYPHER prefix; a RETURN; a final LIMIT (added when missing,
   lowered to MAX_ROWS when larger);
2. EXPLAIN, which plans the query without running it
   (https://neo4j.com/docs/cypher-manual/current/planning-and-tuning/execution-plans/):
   the server's query type must be "r" (read-only; the driver's ResultSummary has
   "r", "w", "rw" or "s"), and the plan may call no procedure outside the allowlist,
   load no CSV and use no apoc/dbms function. The query type alone is not enough:
   LOAD CSV and APOC functions plan as "r".

Then the query runs through ReadOnlyGraph (a READ transaction, so the server also
rejects writes) with a TIMEOUT_S transaction timeout, fetching at most MAX_ROWS rows.
Anything that fails raises CypherRejected (the guard) or a Neo4j error (syntax,
timeout); the caller falls back to the other retrieval paths.
"""

import re
from dataclasses import dataclass
from typing import Any

from kg.client import ReadOnlyGraph

MAX_ROWS = 50
TIMEOUT_S = 5.0
MAX_CHARS = 3000
# read-only introspection; generated queries need no procedure for our questions
ALLOWED_PROCEDURES = frozenset({"db.labels", "db.relationshipTypes", "db.propertyKeys"})

DENIED = [
    (re.compile(r"\b(apoc|dbms|gds)\s*\.", re.I), "apoc/dbms/gds"),
    (
        re.compile(
            r"\b(CREATE|MERGE|DELETE|DETACH|SET|REMOVE|DROP|FOREACH|INSERT)\b", re.I
        ),
        "write clause",
    ),
    (re.compile(r"\bLOAD\s+CSV\b", re.I), "LOAD CSV"),
    (
        re.compile(r"\bIN\s+(?:\d+\s+)?(?:CONCURRENT\s+)?TRANSACTIONS\b", re.I),
        "IN TRANSACTIONS",
    ),
    (
        re.compile(
            r"\b(USE|SHOW|GRANT|DENY|REVOKE|ALTER|RENAME|TERMINATE)\b"
            r"|\b(START|STOP|ENABLE|DISABLE|DEALLOCATE|REALLOCATE)\s+(DATABASES?|SERVERS?)\b",
            re.I,
        ),
        "admin command",
    ),
    (re.compile(r"\b(EXPLAIN|PROFILE)\b|^\s*CYPHER\b", re.I), "query prefix"),
]
CALL = re.compile(r"\bCALL\b", re.I)
PROCEDURE = re.compile(r"\s*([A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)*)\s*\(")
RETURN = re.compile(r"\bRETURN\b", re.I)
FINAL_LIMIT = re.compile(r"\bLIMIT\s+(\S+)\s*$", re.I)


class CypherRejected(ValueError):
    """The guard refused the query; the message says why."""


@dataclass(frozen=True)
class GuardedResult:
    query: str  # as run: the generated query with the forced LIMIT
    keys: list[str]
    rows: list[list[Any]]  # raw values, at most MAX_ROWS


def mask(cypher: str) -> str:
    """`cypher` with the inside of string literals replaced by `x` and comments by
    spaces, same length (positions stay valid); backtick identifiers are kept."""
    out, i, n = [], 0, len(cypher)
    while i < n:
        c = cypher[i]
        if c in "'\"":
            end = i + 1
            while end < n and cypher[end] != c:
                end += 2 if cypher[end] == "\\" else 1
            if end >= n:
                raise CypherRejected("unterminated string literal")
            out.append(c + "x" * (end - i - 1) + c)
            i = end + 1
        elif c == "`":
            end = cypher.find("`", i + 1)
            if end < 0:
                raise CypherRejected("unterminated backtick identifier")
            out.append(cypher[i : end + 1])
            i = end + 1
        elif cypher.startswith("//", i):
            end = cypher.find("\n", i)
            end = n if end < 0 else end
            out.append(" " * (end - i))
            i = end
        elif cypher.startswith("/*", i):
            end = cypher.find("*/", i + 2)
            if end < 0:
                raise CypherRejected("unterminated comment")
            out.append(" " * (end + 2 - i))
            i = end + 2
        else:
            out.append(c)
            i += 1
    return "".join(out)


def check_text(cypher: str) -> str:
    """Layer 1. Returns the query to run (with the forced LIMIT); raises CypherRejected."""
    cypher = cypher.strip()
    if not cypher:
        raise CypherRejected("empty query")
    if len(cypher) > MAX_CHARS:
        raise CypherRejected(f"longer than {MAX_CHARS} characters")
    masked = mask(cypher)
    if masked.rstrip().endswith(";"):
        cut = masked.rstrip().rindex(";")
        cypher, masked = cypher[:cut].rstrip(), masked[:cut].rstrip()
    scan = masked.replace("`", "")  # `apoc`.`cypher` is apoc.cypher
    if ";" in scan:
        raise CypherRejected("more than one statement")
    for pattern, what in DENIED:
        if found := pattern.search(scan):
            raise CypherRejected(f"{what} not allowed: {found.group(0)!r}")
    for call in CALL.finditer(scan):
        proc = PROCEDURE.match(scan, call.end())
        if not proc:
            raise CypherRejected("CALL subquery not allowed")
        name = re.sub(r"\s", "", proc.group(1))
        if name not in ALLOWED_PROCEDURES:
            raise CypherRejected(f"procedure {name} not allowed")
    if not RETURN.search(scan):
        raise CypherRejected("no RETURN")
    limit = FINAL_LIMIT.search(masked)
    if limit is None:
        return f"{cypher}\nLIMIT {MAX_ROWS}"
    if not limit.group(1).isdigit():
        raise CypherRejected(f"LIMIT must be a number, got {limit.group(1)!r}")
    if int(limit.group(1)) > MAX_ROWS:
        return cypher[: limit.start(1)] + str(MAX_ROWS) + cypher[limit.end(1) :]
    return cypher


def _operators(plan: dict | None):
    if plan:
        yield plan
        for child in plan.get("children", []):
            yield from _operators(child)


def check_plan(query_type: str | None, plan: dict | None) -> None:
    """Layer 2, on the EXPLAIN summary; raises CypherRejected."""
    if query_type != "r":
        raise CypherRejected(f"query type {query_type!r}, not read-only ('r')")
    if not plan:
        raise CypherRejected("no plan")
    for op in _operators(plan):
        kind = op.get("operatorType", "").split("@")[0]
        details = str(op.get("args", {}).get("Details", ""))
        if kind == "LoadCSV":
            raise CypherRejected("plan loads CSV")
        if kind == "ProcedureCall":
            name = details.split("(")[0].strip()
            if name not in ALLOWED_PROCEDURES:
                raise CypherRejected(f"plan calls procedure {name}")
        if re.search(r"\b(apoc|dbms|gds)\.", details, re.I):
            raise CypherRejected("plan uses apoc/dbms/gds")


def run(graph: ReadOnlyGraph, cypher: str) -> GuardedResult:
    """Check `cypher` with both layers, then run it read-only and bounded."""
    query = check_text(cypher)
    summary = graph.explain(query, timeout=TIMEOUT_S)
    check_plan(summary.query_type, summary.plan)
    keys, rows = graph.records(query, timeout=TIMEOUT_S, limit=MAX_ROWS)
    return GuardedResult(query, keys, rows)
