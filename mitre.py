"""MITRE ATT&CK stages represented by the simulator's attack payloads."""

MITRE_STAGES = (
    "Initial Access",
    "Execution",
    "Discovery",
    "Privilege Escalation",
)


def create_stage_counts():
    """Return a fresh counter for every displayed MITRE stage."""
    return {stage: 0 for stage in MITRE_STAGES}
