import json
import unittest
from unittest.mock import patch
from reproduction import audit_history as audit


class SourceHistory(unittest.TestCase):
    def test_boundaries(self):
        for stop in (10, 13):
            code = "def select_k(Z, k_range=range(2, %d), n=5): pass" % stop
            self.assertEqual(audit.k_limits(code), [2, stop-1])

    def test_changed_limit(self):
        row = {"tracked_blobs": {}, "default_k_inclusive": [2, 12]}
        with self.assertRaises(ValueError):
            audit.verify(row, {}, "def select_k(Z,k_range=range(2,10)): pass")

    def test_missing_source(self):
        with self.assertRaises(ValueError):
            audit.verify({"tracked_blobs": {"x": "missing"}}, {}, "")

    def test_revision_history(self):
        items = json.loads(audit.HISTORY.read_text(encoding="utf-8"))["revisions"]
        self.assertEqual(len({r["commit"] for r in items}), 4)
        self.assertEqual([r["default_k_inclusive"][1] for r in items], [9,12,12,12])
        self.assertEqual(["metric_registry.yaml" in r["tracked_blobs"] for r in items],
                         [False,False,True,True])

    @patch.object(audit, "git", side_effect=["abc", ""])
    def test_environment_is_not_a_run(self, _):
        env = audit.environment()
        self.assertIsNone(env["started_utc"])
        self.assertEqual(env["verification"], "pending")
        self.assertEqual(env["output_digests"], {})
