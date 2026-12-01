"""Print the token usage of one eval run (USAGE_LOG written by run_eval.sh).

uv run python tests/eval/usage_report.py artifacts/usage_<timestamp>.jsonl
"""

import json
import sys
from collections import defaultdict
from pathlib import Path

FIELDS = ["prompt", "thoughts", "output"]


def main(path: str) -> None:
    totals: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    models: dict[str, set[str]] = defaultdict(set)
    for line in Path(path).read_text().splitlines():
        row = json.loads(line)
        source = row["source"]
        totals[source]["calls"] += row.get("calls", 1)  # kg_mcp: 2 per question
        for field in FIELDS:
            totals[source][field] += row[field]
        models[source].add(row["model"])

    print(f"<!-- {path} -->")
    print("| source | model | calls | prompt | thoughts | output | total |")
    print("|---|---|---|---|---|---|---|")
    grand: dict[str, int] = defaultdict(int)
    for source, t in sorted(totals.items()):
        total = sum(t[f] for f in FIELDS)
        model = ", ".join(sorted(models[source]))
        print(
            f"| {source} | {model} | {t['calls']} | "
            + " | ".join(str(t[f]) for f in FIELDS)
            + f" | {total} |"
        )
        for key in ["calls", *FIELDS]:
            grand[key] += t[key]
    print(
        f"| **all** | | {grand['calls']} | "
        + " | ".join(str(grand[f]) for f in FIELDS)
        + f" | {sum(grand[f] for f in FIELDS)} |"
    )


if __name__ == "__main__":
    main(sys.argv[1])
