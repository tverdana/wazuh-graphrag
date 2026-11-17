"""Command line of the knowledge graph ETL.

    uv run kg load attack|rules|runbooks   load a source into Neo4j (idempotent; applies the schema first)

Loads are the only writers of the graph (kg.writer.GraphWriter).
"""

import argparse
import logging
import sys

import neo4j
from wazuh_mcp.clients import WazuhError
from wazuh_mcp.settings import LabOnlyError

from kg.etl import LoadError, LoadReport, attack, rules, runbooks
from kg.ontology import statements
from kg.writer import GraphWriter

LOADERS = {"attack": attack.load, "rules": rules.load, "runbooks": runbooks.load}
SCHEMA_COUNTERS = ("constraints_added", "indexes_added")


def print_report(report: LoadReport) -> None:
    print(f"\n== {report.name}: {report.source} {report.source_version}")
    print(
        f"  {'':44} {'rows':>6} {'created':>8} {'updated':>8} {'deleted':>8} {'stale':>6}"
    )
    for what, rows, c in report.changes:
        print(
            f"  {what:44} {rows:6} {c.created:8} {c.updated:8} {c.deleted:8} {c.stale:6}"
        )
        if c.missing_endpoint:
            print(f"    ! {c.missing_endpoint} not created: start or end node missing")
    counters = report.counters()
    print(
        "  neo4j:",
        " ".join(f"{k}={v}" for k, v in counters.items() if k not in SCHEMA_COUNTERS),
    )
    data = report.data
    if data.skipped:
        print("  skipped:")
        for reason, count in sorted(data.skipped.items()):
            print(f"    {count:6}  {reason}")
    if data.unresolved:
        print(f"  unresolved ({len(data.unresolved)}):")
        for ref, where in sorted(data.unresolved.items()):
            why = data.reasons.get(ref, "")
            shown = ", ".join(map(str, where[:8])) + (" …" if len(where) > 8 else "")
            print(f"    {ref:22} {why:28} referenced by {shown}")


def cmd_load(what: str) -> int:
    with GraphWriter.connect() as writer:
        schema = writer.apply_schema(statements())
        print(
            f"schema: {schema['constraints_added']} constraints, "
            f"{schema['indexes_added']} indexes added"
        )
        print_report(LOADERS[what](writer))
    return 0


def main(argv: list[str] | None = None) -> int:
    # Neo4j notifications ("label does not exist" on an empty graph) are noise here
    logging.getLogger("neo4j.notifications").setLevel(logging.ERROR)
    parser = argparse.ArgumentParser(prog="kg", description=__doc__.split("\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    load = sub.add_parser("load", help="load a source into Neo4j")
    load.add_argument("what", choices=list(LOADERS))
    args = parser.parse_args(argv)
    try:
        return cmd_load(args.what)
    except (LoadError, WazuhError, LabOnlyError, neo4j.exceptions.Neo4jError) as e:
        print(f"kg: error: {e}", file=sys.stderr)
        return 1
    except neo4j.exceptions.ServiceUnavailable as e:
        print(f"kg: error: Neo4j is not reachable (kg/kg.sh up): {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
