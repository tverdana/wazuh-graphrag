# Knowledge bundle log

## 2026-11-18
* **Update**: [Lab environment](/reference/lab-environment.md) lists the new SSH bastion agent 003 `lab-jump-01`, the web access log, the new FIM directories and the nine scripted scenarios of `lab/lab.sh scenarios`.
* **Update**: [Agent disconnected](/runbooks/agent-disconnected.md) now cites T1685 *Disable or Modify Tools* ("formerly T1562.001") in its text and `mitre_techniques`; ATT&CK v20 revoked T1562.001 in favour of T1685. The Wazuh rules 504/505/506 still name T1562.001; the graph loader follows the revoked-by replacement.

## 2026-11-17
* **Update**: Added the producer-defined key `mitre_techniques` to the five [runbooks](/runbooks/index.md), next to `wazuh_rules`, for the knowledge graph's `COVERS` edges. It lists only the ATT&CK ids each runbook already cites (none for prompt injection). [Agent disconnected](/runbooks/agent-disconnected.md) cites T1562.001, which ATT&CK v20 revoked (replaced by T1685); the id is kept as the runbook states it and the graph loader reports it as unresolved.

## 2026-10-25
* **Update**: Added `asset_agent` (A2A inventory server) to [Lab environment](/reference/lab-environment.md).
* **Creation**: Bootstrapped the bundle by `claude-code/claude-opus-5-5`: five [runbooks](/runbooks/index.md), five [ADRs](/decisions/index.md) and two [reference](/reference/index.md) concepts. Rule ids, levels and MITRE mappings were checked against the live lab (Wazuh 4.14.9) through the read-only `explain_rule` tool. No concept is human-reviewed yet (trust tier: unverified).
