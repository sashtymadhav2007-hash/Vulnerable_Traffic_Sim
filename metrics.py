"""Runtime metrics for generated traffic."""

from mitre import create_stage_counts


class SimulationMetrics:
    """Keeps the UI-facing counts for vulnerable traffic by MITRE stage."""

    def __init__(self):
        self.mitre_counts = create_stage_counts()

    def record(self, entry):
        """Record a vulnerable entry when it maps to a tracked stage."""
        stage = entry.get("stage")
        if entry.get("is_vulnerable") and stage in self.mitre_counts:
            self.mitre_counts[stage] += 1

    def reset(self):
        for stage in self.mitre_counts:
            self.mitre_counts[stage] = 0

    def summary(self):
        return "   |   ".join(
            f"{stage}: {count}" for stage, count in self.mitre_counts.items()
        )
