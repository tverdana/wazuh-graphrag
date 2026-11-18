// Integrity rules of ontology v1 that Neo4j Community cannot enforce as constraints.
// Each `// name:` query returns one row per violation; a valid graph returns 0 rows.
// Run: uv run kg validate (read-only). Expected security observations about the
// lab (coverage gaps) are not integrity violations: they live in findings.cypher.

// name: relationship_matches_ontology
// Every relationship between ontology nodes is one of the ontology v1 triples.
MATCH (a)-[r]->(b)
WHERE (a:Technique|Tactic|Mitigation|ThreatGroup|Rule|Runbook|Host|Agent|Team|Alert|Card)
  AND NOT [head(labels(a)), type(r), head(labels(b))] IN [
    ['Technique', 'IN_TACTIC', 'Tactic'],
    ['Technique', 'SUBTECHNIQUE_OF', 'Technique'],
    ['Technique', 'MITIGATED_BY', 'Mitigation'],
    ['ThreatGroup', 'USES', 'Technique'],
    ['Rule', 'CHILD_OF', 'Rule'],
    ['Rule', 'DETECTS', 'Technique'],
    ['Runbook', 'COVERS', 'Rule'],
    ['Runbook', 'COVERS', 'Technique'],
    ['Host', 'RUNS_AGENT', 'Agent'],
    ['Host', 'OWNED_BY', 'Team'],
    ['Alert', 'RAISED_ON', 'Host'],
    ['Alert', 'TRIGGERED_BY', 'Rule'],
    ['Card', 'DESCRIBES', 'Host'],
    ['Card', 'DESCRIBES', 'Team'],
    ['Card', 'DESCRIBES', 'Agent'],
    ['Card', 'DESCRIBES', 'Rule'],
    ['Card', 'DESCRIBES', 'Technique'],
    ['Card', 'DESCRIBES', 'Tactic'],
    ['Card', 'DESCRIBES', 'Mitigation'],
    ['Card', 'DESCRIBES', 'Runbook']
  ]
RETURN labels(a) AS start, type(r) AS type, labels(b) AS end, count(*) AS count;

// name: node_has_id_and_provenance
// Every ontology node has an id, a source and a source_version.
MATCH (n:Technique|Tactic|Mitigation|ThreatGroup|Rule|Runbook|Host|Agent|Team|Alert|Card)
WHERE n.id IS NULL OR n.source IS NULL OR n.source_version IS NULL
RETURN labels(n) AS labels, n.id AS id, n.source AS source,
       n.source_version AS source_version;

// name: subtechnique_has_one_parent
// A sub-technique has exactly one parent: a technique (not a sub-technique)
// whose id prefixes its own (T1110.001 -> T1110).
MATCH (t:Technique {is_subtechnique: true})
OPTIONAL MATCH (t)-[:SUBTECHNIQUE_OF]->(p:Technique)
WITH t, collect(p) AS parents
WHERE size(parents) <> 1
   OR parents[0].is_subtechnique
   OR NOT t.id STARTS WITH parents[0].id + '.'
RETURN t.id AS technique, [p IN parents | p.id] AS parents;

// name: only_subtechniques_have_parent
MATCH (t:Technique)-[:SUBTECHNIQUE_OF]->(p:Technique)
WHERE t.is_subtechnique IS NULL OR NOT t.is_subtechnique
RETURN t.id AS technique, p.id AS parent;

// name: technique_has_tactic
MATCH (t:Technique)
WHERE NOT EXISTS { (t)-[:IN_TACTIC]->(:Tactic) }
RETURN t.id AS technique;

// name: detects_target_is_active_technique
// DETECTS points at an ATT&CK technique that is neither revoked nor deprecated
// (the loader skips those objects, so this guards against later regressions).
MATCH (r:Rule)-[:DETECTS]->(t)
WHERE NOT t:Technique
   OR coalesce(t.source, '') <> 'mitre-attack/enterprise-attack'
   OR t.revoked = true
   OR t.deprecated = true
RETURN r.id AS rule, t.id AS target, labels(t) AS labels;

// name: rule_child_of_acyclic
MATCH (r:Rule)
WHERE EXISTS { (r)-[:CHILD_OF]->+(r) }
RETURN r.id AS rule;

// name: alert_has_one_rule_and_one_host
// Stage 1b: every Alert was triggered by exactly one Rule on exactly one Host.
MATCH (a:Alert)
WITH a,
     COUNT { (a)-[:TRIGGERED_BY]->(:Rule) } AS rules,
     COUNT { (a)-[:RAISED_ON]->(:Host) } AS hosts
WHERE rules <> 1 OR hosts <> 1
RETURN a.id AS alert, rules, hosts;

// name: card_text_and_embedding
// Stage 2a: every Card has a known type, its text with a matching SHA-256 (the
// embedding was made from this text), a token count and a 1024-d embedding.
MATCH (c:Card)
WHERE NOT c.type IN ['host', 'team', 'agent', 'activity', 'rule', 'technique',
                     'tactic', 'mitigation', 'runbook']
   OR c.text IS NULL OR trim(c.text) = ''
   OR c.text_sha256 IS NULL OR c.text_sha256 <> apoc.util.sha256([c.text])
   OR c.tokens IS NULL OR c.tokens < 1
   OR c.embedding IS NULL OR size(c.embedding) <> 1024
   OR c.embedding_model IS NULL
RETURN c.id AS card, c.type AS type, size(c.embedding) AS dimensions;

// name: card_describes_its_entity_ids
// A Card's DESCRIBES edges are exactly its entity_ids (`Label:id`, subject first),
// and the subject's label fits the card type.
MATCH (c:Card)
WITH c, [(c)-[:DESCRIBES]->(x) | head(labels(x)) + ':' + toString(x.id)] AS described
WITH c, described,
     {host: 'Host', team: 'Team', agent: 'Agent', activity: 'Host', rule: 'Rule',
      technique: 'Technique', tactic: 'Tactic', mitigation: 'Mitigation',
      runbook: 'Runbook'}[c.type] AS subject_label
WHERE size(described) <> size(c.entity_ids)
   OR any(e IN c.entity_ids WHERE NOT e IN described)
   OR NOT c.entity_ids[0] STARTS WITH subject_label + ':'
RETURN c.id AS card, [e IN c.entity_ids WHERE NOT e IN described] AS missing,
       size(described) AS edges, size(c.entity_ids) AS entity_ids;

// name: cards_cover_the_corpus_scope
// When the retrieval layer is loaded: every host, team and runbook, every rule that
// fired, every technique such a rule detects and every host-day with alerts has its
// card. (A graph without cards is valid: the layer is optional.)
MATCH (any:Card) WITH count(any) AS cards WHERE cards > 0
CALL () {
  MATCH (n:Host|Team|Runbook)
  RETURN toLower(head(labels(n))) + '/' + n.id AS card,
         head(labels(n)) + ':' + n.id AS subject
  UNION
  MATCH (:Alert)-[:TRIGGERED_BY]->(r:Rule)
  RETURN 'rule/' + toString(r.id) AS card, 'Rule:' + toString(r.id) AS subject
  UNION
  MATCH (:Alert)-[:TRIGGERED_BY]->(:Rule)-[:DETECTS]->(t:Technique)
  RETURN 'technique/' + t.id AS card, 'Technique:' + t.id AS subject
  UNION
  MATCH (a:Alert)-[:RAISED_ON]->(h:Host)
  RETURN 'activity/' + h.id + '/' + substring(a.timestamp, 0, 10) AS card,
         'Host:' + h.id AS subject
}
WITH card, subject
WHERE NOT EXISTS { MATCH (c:Card {id: card}) WHERE c.entity_ids[0] = subject }
RETURN card AS missing_card, subject
ORDER BY missing_card;
