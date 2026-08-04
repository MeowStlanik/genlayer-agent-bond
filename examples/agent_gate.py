# Pseudocode integration: query trust(agent_id) and require ACTIVE + minimum bond.
def route_task(agentbond, agent_id, minimum_bond):
    status, bond, violations, severity, bitmap, version, score, pending = agentbond.trust(agent_id)
    if status != "ACTIVE" or bond < minimum_bond or pending != 0:
        raise RuntimeError("agent does not satisfy the gate")
    return {"score": score, "rulebook": version, "rules_bitmap": bitmap}
