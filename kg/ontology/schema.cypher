// Ontology v1 of the Wazuh GraphRAG knowledge graph (docs/ontology.md).
// Applied before every `uv run kg load ...`; every statement is idempotent.
// Neo4j Community has only uniqueness constraints (existence, type and key
// constraints need Enterprise), so the other rules are queries in validate.cypher.

// One uniqueness constraint per label on `id`. Each creates a range index, so
// MERGE and lookups by id need no extra index.
CREATE CONSTRAINT technique_id IF NOT EXISTS FOR (n:Technique) REQUIRE n.id IS UNIQUE;
CREATE CONSTRAINT tactic_id IF NOT EXISTS FOR (n:Tactic) REQUIRE n.id IS UNIQUE;
CREATE CONSTRAINT mitigation_id IF NOT EXISTS FOR (n:Mitigation) REQUIRE n.id IS UNIQUE;
CREATE CONSTRAINT threat_group_id IF NOT EXISTS FOR (n:ThreatGroup) REQUIRE n.id IS UNIQUE;
CREATE CONSTRAINT rule_id IF NOT EXISTS FOR (n:Rule) REQUIRE n.id IS UNIQUE;
CREATE CONSTRAINT runbook_id IF NOT EXISTS FOR (n:Runbook) REQUIRE n.id IS UNIQUE;
// Stage 1b labels (defined now, loaded later)
CREATE CONSTRAINT host_id IF NOT EXISTS FOR (n:Host) REQUIRE n.id IS UNIQUE;
CREATE CONSTRAINT agent_id IF NOT EXISTS FOR (n:Agent) REQUIRE n.id IS UNIQUE;
CREATE CONSTRAINT team_id IF NOT EXISTS FOR (n:Team) REQUIRE n.id IS UNIQUE;
CREATE CONSTRAINT alert_id IF NOT EXISTS FOR (n:Alert) REQUIRE n.id IS UNIQUE;
// Stage 2a: retrieval layer
CREATE CONSTRAINT card_id IF NOT EXISTS FOR (n:Card) REQUIRE n.id IS UNIQUE;

// Lookups by name ("Brute Force", "APT28") and range filters other than id
CREATE INDEX technique_name IF NOT EXISTS FOR (n:Technique) ON (n.name);
CREATE INDEX threat_group_name IF NOT EXISTS FOR (n:ThreatGroup) ON (n.name);
CREATE INDEX rule_level IF NOT EXISTS FOR (n:Rule) ON (n.level);
CREATE INDEX agent_name IF NOT EXISTS FOR (n:Agent) ON (n.name);
CREATE INDEX alert_timestamp IF NOT EXISTS FOR (n:Alert) ON (n.timestamp);

// Stage 2a: vector index of the card embeddings (Ollama qwen3-embedding:0.6b, D3).
// Community indexes vectors stored as LIST<FLOAT>; queried with the SEARCH clause.
// No quantization (the 2026.08+ default is 'binary'): ~100 cards gain nothing from
// it, and the baseline's ranking should not depend on it (D16).
CREATE VECTOR INDEX card_embedding IF NOT EXISTS FOR (n:Card) ON n.embedding
OPTIONS {indexConfig: {`vector.dimensions`: 1024, `vector.similarity_function`: 'cosine',
                       `vector.quantization.type`: 'none'}};

// Stage 2b: entity linking by name (hybrid strategy, kg.retrieval.linking): technique,
// tactic and mitigation names and runbook titles. Queried with the SEARCH clause.
CREATE FULLTEXT INDEX entity_names IF NOT EXISTS
FOR (n:Technique|Tactic|Mitigation|Runbook) ON EACH [n.name, n.title];
