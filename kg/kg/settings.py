"""Neo4j connection settings.

Values come from environment variables, falling back to kg/.env (written once by
`kg/kg.sh up`). Neo4j Community has a single admin-level user, so the same
password serves the read-only client and future writers.
"""

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_ENV_FILE = Path(__file__).resolve().parents[1] / ".env"


@dataclass(frozen=True)
class Neo4jSettings:
    password: str = field(repr=False)
    uri: str = "bolt://127.0.0.1:7687"
    user: str = "neo4j"
    database: str = "neo4j"


def read_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip().strip("'\"")
    return values


def load_settings(environ: Mapping[str, str] | None = None) -> Neo4jSettings:
    environ = os.environ if environ is None else environ
    env_file = Path(environ.get("KG_ENV_FILE", DEFAULT_ENV_FILE))
    file_values = read_env_file(env_file)

    def get(key: str, default: str = "") -> str:
        return environ.get(key) or file_values.get(key) or default

    if not get("NEO4J_PASSWORD"):
        raise RuntimeError(
            f"NEO4J_PASSWORD is not set; run `kg/kg.sh up` to create {env_file} "
            "or set it as an environment variable"
        )
    return Neo4jSettings(
        password=get("NEO4J_PASSWORD"),
        uri=get("NEO4J_URI", "bolt://127.0.0.1:7687"),
        user=get("NEO4J_USER", "neo4j"),
        database=get("NEO4J_DATABASE", "neo4j"),
    )
