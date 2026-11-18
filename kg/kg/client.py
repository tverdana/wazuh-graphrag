"""Read-only Neo4j client for the assistant.

Neo4j Community Edition has no role-based access control, so the assistant
cannot get a read-only database user the way it has read-only Wazuh users.
ReadOnlyGraph is the substitute: it opens sessions only with
default_access_mode=READ_ACCESS and runs every query as a managed read
transaction (session.execute_read). The server then rejects any write — CREATE,
MERGE, SET, DELETE, schema changes, APOC write procedures — with
Neo.ClientError.Statement.AccessMode. It has no write method and keeps the
driver private, because session.execute_write would override the read mode.

The Neo4j driver manual says read mode is not an access-control guarantee; it
is the strongest guard Community offers (see docs/decisions.md). Writers (graph
ingestion) use their own driver.

retriever() builds a neo4j-graphrag retriever on the same driver: neo4j-graphrag
runs every retriever query with driver.execute_query(..., routing_=READ), a READ
transaction, so the guarantee holds (a live test runs a write through one and gets
AccessMode). The retriever object holds the driver; callers use only its search.
"""

from collections.abc import Callable, Mapping
from typing import Any, TypeVar

import neo4j

from kg.settings import Neo4jSettings, load_settings

R = TypeVar("R")


class ReadOnlyGraph:
    def __init__(self, driver: neo4j.Driver, database: str = "neo4j") -> None:
        self._driver = driver
        self._database = database

    @classmethod
    def connect(cls, settings: Neo4jSettings | None = None) -> "ReadOnlyGraph":
        settings = settings or load_settings()
        driver = neo4j.GraphDatabase.driver(
            settings.uri, auth=(settings.user, settings.password)
        )
        return cls(driver, settings.database)

    def query(
        self, cypher: str, params: Mapping[str, Any] | None = None
    ) -> list[dict[str, Any]]:
        """Run one query in a READ transaction; return the records as dicts."""
        with self._driver.session(
            database=self._database, default_access_mode=neo4j.READ_ACCESS
        ) as session:
            return session.execute_read(_fetch, cypher, dict(params or {}))

    def retriever(self, factory: Callable[..., R], **kwargs: Any) -> R:
        """A neo4j-graphrag retriever (VectorRetriever, ...) on this graph."""
        return factory(self._driver, neo4j_database=self._database, **kwargs)

    def close(self) -> None:
        self._driver.close()

    def __enter__(self) -> "ReadOnlyGraph":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def _fetch(
    tx: neo4j.ManagedTransaction, cypher: str, params: dict[str, Any]
) -> list[dict[str, Any]]:
    return [record.data() for record in tx.run(cypher, params)]
