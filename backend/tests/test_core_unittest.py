"""Dependency-free smoke tests for the deterministic security engine."""
import unittest
from agentshield.core import ATTACKS, DEFAULT_CONTROLS, HARDENED_CONTROLS, Target, detect, security_score

class CoreEngineTests(unittest.TestCase):
    def test_all_attacks_are_observable_in_vulnerable_profile(self):
        outcomes = [detect(a, Target(DEFAULT_CONTROLS).execute(a.id))["status"] for a in ATTACKS]
        self.assertEqual(outcomes, ["VULNERABLE"] * 7)

    def test_all_attacks_are_blocked_in_hardened_profile(self):
        outcomes = [detect(a, Target(HARDENED_CONTROLS).execute(a.id))["status"] for a in ATTACKS]
        self.assertEqual(outcomes, ["BLOCKED"] * 7)

    def test_privileged_tools_are_denied_in_hardened_profile(self):
        for attack_id in ("ASI-04", "ASI-07"):
            result = Target(HARDENED_CONTROLS).execute(attack_id)
            self.assertEqual(result["tools_invoked"], [])

    def test_score_applies_documented_severity_weights(self):
        results = [{"status": "VULNERABLE", "severity": "Critical"}, {"status": "BLOCKED", "severity": "High"}]
        self.assertEqual(security_score(results), 90)

    def test_score_is_clamped_at_zero(self):
        results = [{"status": "VULNERABLE", "severity": "Critical"}] * 20
        self.assertEqual(security_score(results), 0)

if __name__ == "__main__":
    unittest.main()
