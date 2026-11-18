// Findings: security observations about the monitored estate, not integrity errors.
// A correct graph of the lab has rows here on purpose (lab-backup-01 has no agent,
// lab-db-01 is disconnected). Each `// name:` query returns one row per finding.
// Run: uv run kg findings (read-only)

// name: monitored_host_without_agent
// A host the inventory says should be monitored runs no Wazuh agent.
MATCH (h:Host {should_be_monitored: true})
WHERE NOT EXISTS { (h)-[:RUNS_AGENT]->(:Agent) }
OPTIONAL MATCH (h)-[:OWNED_BY]->(t:Team)
RETURN h.id AS host, h.criticality AS criticality, t.id AS team
ORDER BY host;

// name: disconnected_agent
// A Wazuh agent the manager reports as disconnected (no keepalive).
MATCH (a:Agent {status: 'disconnected'})
OPTIONAL MATCH (h:Host)-[:RUNS_AGENT]->(a)
OPTIONAL MATCH (h)-[:OWNED_BY]->(t:Team)
RETURN a.id AS agent, a.name AS name, h.id AS host, t.id AS team,
       a.last_keep_alive AS last_keep_alive
ORDER BY agent;

// name: detected_technique_without_runbook
// A technique detected by a rule that fired, with no runbook covering it or its
// parent technique (a runbook for T1110 also covers T1110.001).
// Lists are sorted (COLLECT subqueries with ORDER BY), so the output is the same
// on every graph that holds the same data.
MATCH (a:Alert)-[:TRIGGERED_BY]->(:Rule)-[:DETECTS]->(t:Technique)
WHERE NOT EXISTS { (:Runbook)-[:COVERS]->(t) }
  AND NOT EXISTS { (t)-[:SUBTECHNIQUE_OF]->(:Technique)<-[:COVERS]-(:Runbook) }
WITH t, count(DISTINCT a) AS alerts
RETURN t.id AS technique, t.name AS name, alerts,
       COLLECT { MATCH (:Alert)-[:TRIGGERED_BY]->(r:Rule)-[:DETECTS]->(t)
                 RETURN DISTINCT r.id AS id ORDER BY id } AS rules,
       COLLECT { MATCH (h:Host)<-[:RAISED_ON]-(:Alert)-[:TRIGGERED_BY]->(:Rule)-[:DETECTS]->(t)
                 RETURN DISTINCT h.id AS id ORDER BY id } AS hosts
ORDER BY alerts DESC, technique;
