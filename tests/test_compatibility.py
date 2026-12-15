"""Synthetic, offline deployment compatibility fixtures."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "autopilot"))
from check_compatibility import JOBS, check


class Compatibility(unittest.TestCase):
    def setUp(self):
        self.cfg = dict(node="demo", frr_nodes=["r1"], peer_node="old",
                        peer_device="old-peer")
        self.snapshot = dict(node="demo", observed_at=100, identity=self.cfg,
                             owner_policy=True, registered=["r1"],
                             jobs={k: dict(principal=True, append=[]) for k in JOBS})

    def test_missing_peer_and_signer_are_distinct(self):
        results = check(self.snapshot, now=101)
        self.assertEqual(len(results), 6)
        self.assertIn("peer_not_registered", results["autopilot"]["issues"])
        self.assertIn("legacy_sign_outcome_unsupported",
                      results["autopilot-chainwalk"]["issues"])
        self.assertIn("running_config_command_unclassified",
                      results["config-backup"]["issues"])

    def test_peerless_is_not_successful_comparison(self):
        candidate = dict(self.cfg, peer_device=None, peer_node=None)
        results = check(self.snapshot, candidate, now=101)
        self.assertEqual(results["autopilot-comparator"]["status"], "not_configured")
        self.assertNotIn("peer_not_registered", results["autopilot"]["issues"])
        self.assertEqual(results["autopilot"]["status"], "blocked")

    def test_trusted_appender_does_not_imply_read_access(self):
        self.snapshot["jobs"]["evidence"] = dict(principal=False, append=["evidence_item"])
        issues = check(self.snapshot, now=101)["evidence"]["issues"]
        self.assertEqual(issues, ["no_current_read_principal", "append_unsupported/observation"])

    def test_reject_incomplete_mismatched_or_stale(self):
        for candidate in [dict(self.cfg, peer_node=None), dict(self.cfg, node="other"),
                          dict(self.cfg, frr_nodes=["r1", "r1"])]:
            with self.assertRaises(ValueError):
                check(self.snapshot, candidate, now=101)
        for stamp in (99, 86501):
            with self.assertRaises(ValueError):
                check(self.snapshot, now=stamp)

    def test_no_conflict_is_not_qualification(self):
        self.snapshot["owner_policy"] = False
        self.snapshot["registered"].append("old-peer")
        results = check(self.snapshot, now=101)
        self.assertEqual({v["status"] for v in results.values()}, {"unchecked"})


if __name__ == "__main__":
    unittest.main()
