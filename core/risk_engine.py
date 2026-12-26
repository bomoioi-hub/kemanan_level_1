"""Penilaian risiko: Risk Score = Likelihood x Impact, lalu dipetakan ke lima tingkat."""
from .common import SKILL_ROOT, AsasError, load_json


class RiskEngine:
    def __init__(self, policy=None):
        self.policy = policy or load_json(SKILL_ROOT / "config" / "risk-policy.json")
        self.bands = sorted(self.policy["bands"], key=lambda b: b["min"])
        expected = 1
        for b in self.bands:
            if b["min"] != expected or b["max"] < b["min"]:
                raise AsasError("risk-policy.json: rentang skor harus menyambung dari 1 sampai 25.")
            expected = b["max"] + 1
        if expected != 26:
            raise AsasError("risk-policy.json: rentang skor harus berakhir di 25.")

    def assess(self, likelihood, impact, context=""):
        for name, v in (("likelihood", likelihood), ("impact", impact)):
            if isinstance(v, bool) or not isinstance(v, int) or not 1 <= v <= 5:
                raise AsasError(f"{name} harus bilangan bulat 1 sampai 5.")
        score = likelihood * impact
        band = next(b for b in self.bands if b["min"] <= score <= b["max"])
        basis = f"L{likelihood}: {self.policy['likelihood'][str(likelihood)]}; I{impact}: {self.policy['impact'][str(impact)]}"
        return {"likelihood": likelihood, "impact": impact, "score": score, "level": band["level"],
                "risk": band["label"], "priority": band["priority"], "basis": basis + (f" ({context})" if context else "")}

    def labels(self):
        return [(b["level"], b["label"], b["label_en"]) for b in self.bands]
