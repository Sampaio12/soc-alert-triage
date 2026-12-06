"""Tests for soc-alert-triage. Stdlib only (unittest). Run: python -m unittest discover -s tests -v"""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from soc_triage import ingest, scoring, mitre, fusion, ledger
from soc_triage.cli import main
from soc_triage.ingest import AlertValidationError, validate_alert, load_alerts

BASE = {
    "id": "ALT-0001",
    "timestamp": "2026-12-05T14:03:00Z",
    "source": "edr",
    "indicator": "185.220.101.47",
    "indicator_type": "ip",
    "alert_type": "malware-detected",
}


def alert(**overrides):
    data = dict(BASE)
    data.update(overrides)
    return validate_alert(data)


class IngestTests(unittest.TestCase):
    def test_valid_alert(self):
        a = alert()
        self.assertEqual(a.id, "ALT-0001")
        self.assertEqual(a.indicator_type, "ip")

    def test_unknown_field_rejected(self):
        with self.assertRaises(AlertValidationError):
            validate_alert({**BASE, "surprise_field": 1})

    def test_missing_field_rejected(self):
        data = dict(BASE)
        del data["source"]
        with self.assertRaises(AlertValidationError):
            validate_alert(data)

    def test_unknown_alert_type_rejected(self):
        with self.assertRaises(AlertValidationError):
            alert(alert_type="alien-invasion")

    def test_unknown_indicator_type_rejected(self):
        with self.assertRaises(AlertValidationError):
            alert(indicator_type="carrier-pigeon")

    def test_bad_timestamp_rejected(self):
        with self.assertRaises(AlertValidationError):
            alert(timestamp="yesterday-ish")

    def test_naive_timestamp_treated_as_utc(self):
        a = alert(timestamp="2026-12-05T14:03:00")
        self.assertEqual(a.timestamp.tzinfo is not None, True)

    def test_bad_raw_severity_rejected(self):
        with self.assertRaises(AlertValidationError):
            alert(raw_severity="apocalyptic")

    def test_bad_tags_rejected(self):
        with self.assertRaises(AlertValidationError):
            alert(tags="not-a-list")

    def test_load_jsonl_skips_bad_lines_and_keeps_good(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "a.jsonl"
            p.write_text(json.dumps(BASE) + "\n" + "{not json\n" +
                         json.dumps({**BASE, "id": "ALT-0002", "extra": 1}) + "\n",
                         encoding="utf-8")
            result = load_alerts(p)
            self.assertEqual(len(result.alerts), 1)
            self.assertEqual(len(result.errors), 2)

    def test_duplicate_id_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "a.json"
            p.write_text(json.dumps([BASE, BASE]), encoding="utf-8")
            result = load_alerts(p)
            self.assertEqual(len(result.alerts), 1)
            self.assertEqual(len(result.errors), 1)

    def test_missing_file(self):
        with self.assertRaises(FileNotFoundError):
            load_alerts("/tmp/does-not-exist-soc-triage.jsonl")

    def test_unsupported_extension(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "a.csv"
            p.write_text("x", encoding="utf-8")
            with self.assertRaises(AlertValidationError):
                load_alerts(p)


class ScoringTests(unittest.TestCase):
    def test_ransomware_is_critical_and_explained(self):
        s = scoring.score_alert(alert(alert_type="ransomware-behavior",
                                      raw_severity="critical", user="admin"))
        self.assertEqual(s.level, "critical")
        self.assertGreaterEqual(s.score, 80)
        self.assertIn("ransomware-behavior", s.explanation)
        self.assertIn("human", s.explanation.lower())

    def test_port_scan_is_low(self):
        s = scoring.score_alert(alert(alert_type="port-scan", raw_severity="low"))
        self.assertEqual(s.level, "low")

    def test_breakdown_sums_to_score(self):
        s = scoring.score_alert(alert(raw_severity="high"), fused_count=3)
        total = sum(b.points for b in s.breakdown)
        self.assertEqual(total, s.score)
        self.assertTrue(all(b.rule and b.reason for b in s.breakdown))

    def test_fused_repeats_raise_score(self):
        single = scoring.score_alert(alert(alert_type="port-scan"))
        fused = scoring.score_alert(alert(alert_type="port-scan"), fused_count=5)
        self.assertGreater(fused.score, single.score)

    def test_score_clamped_to_100(self):
        s = scoring.score_alert(alert(alert_type="ransomware-behavior",
                                      raw_severity="critical", user="admin"), fused_count=9)
        self.assertLessEqual(s.score, 100)

    def test_level_thresholds(self):
        self.assertEqual(scoring.level_for_score(80), "critical")
        self.assertEqual(scoring.level_for_score(79), "high")
        self.assertEqual(scoring.level_for_score(60), "high")
        self.assertEqual(scoring.level_for_score(40), "medium")
        self.assertEqual(scoring.level_for_score(39), "low")

    def test_queue_is_sorted_highest_first(self):
        low = scoring.score_alert(alert(id="L", alert_type="port-scan"))
        high = scoring.score_alert(alert(id="H", alert_type="ransomware-behavior"))
        queue = scoring.triage_queue([low, high])
        self.assertEqual(queue[0].alert.id, "H")

    def test_every_level_has_a_recommended_action(self):
        for level in ("critical", "high", "medium", "low"):
            self.assertIn(level, scoring.RECOMMENDED_ACTIONS)
            self.assertTrue(scoring.RECOMMENDED_ACTIONS[level])


class MitreTests(unittest.TestCase):
    def test_every_known_alert_type_has_a_mapping(self):
        for alert_type in ingest.KNOWN_ALERT_TYPES:
            mappings = mitre.map_alert(alert_type)
            self.assertTrue(mappings, alert_type)
            for m in mappings:
                self.assertTrue(m.tactic and m.technique_id and m.technique)

    def test_phishing_maps_to_initial_access(self):
        self.assertIn("Initial Access", mitre.tactics_for("phishing"))

    def test_ransomware_maps_to_impact_t1486(self):
        ids = [m.technique_id for m in mitre.map_alert("ransomware-behavior")]
        self.assertIn("T1486", ids)

    def test_unknown_type_maps_to_empty(self):
        self.assertEqual(mitre.map_alert("nope"), [])


class FusionTests(unittest.TestCase):
    def test_same_indicator_within_window_fuses(self):
        a1 = alert(id="A1", timestamp="2026-12-05T14:00:00Z")
        a2 = alert(id="A2", timestamp="2026-12-05T14:30:00Z")
        fused = fusion.fuse_alerts([a1, a2], window_minutes=60)
        self.assertEqual(len(fused), 1)
        self.assertEqual(fused[0].count, 2)
        self.assertEqual(fused[0].ids, ["A1", "A2"])

    def test_outside_window_does_not_fuse(self):
        a1 = alert(id="A1", timestamp="2026-12-05T14:00:00Z")
        a2 = alert(id="A2", timestamp="2026-12-05T16:30:00Z")
        self.assertEqual(len(fusion.fuse_alerts([a1, a2], window_minutes=60)), 2)

    def test_different_source_does_not_fuse(self):
        a1 = alert(id="A1")
        a2 = alert(id="A2", source="firewall")
        self.assertEqual(len(fusion.fuse_alerts([a1, a2])), 2)

    def test_bad_window_rejected(self):
        with self.assertRaises(ValueError):
            fusion.fuse_alerts([alert()], window_minutes=0)


class LedgerTests(unittest.TestCase):
    def setUp(self):
        self._old = os.environ.get(ledger.ENV_VAR)
        os.environ[ledger.ENV_VAR] = "test-key-for-unit-tests-only"
        self._td = tempfile.TemporaryDirectory()
        self.path = Path(self._td.name) / "ledger.jsonl"

    def tearDown(self):
        self._td.cleanup()
        if self._old is None:
            os.environ.pop(ledger.ENV_VAR, None)
        else:
            os.environ[ledger.ENV_VAR] = self._old

    def _entry(self, alert_id="ALT-0001"):
        return ledger.append_entry(self.path, alert_id=alert_id, decision="recommend:high",
                                   level="high", score=70,
                                   recommended_action="Investigate.",
                                   rationale="test rationale")

    def test_append_and_verify_ok(self):
        self._entry()
        self._entry("ALT-0002")
        ok, problems = ledger.verify_ledger(self.path)
        self.assertTrue(ok, problems)
        entries = ledger.read_entries(self.path)
        self.assertEqual([e["seq"] for e in entries], [1, 2])
        self.assertEqual(entries[1]["prev_hash"], entries[0]["hash"])

    def test_tampered_entry_fails_verification(self):
        self._entry()
        lines = self.path.read_text(encoding="utf-8").splitlines()
        entry = json.loads(lines[0])
        entry["score"] = 1  # tamper after signing
        self.path.write_text(json.dumps(entry) + "\n", encoding="utf-8")
        ok, problems = ledger.verify_ledger(self.path)
        self.assertFalse(ok)
        self.assertTrue(any("tamper" in p or "mismatch" in p for p in problems))

    def test_missing_key_fails_closed(self):
        del os.environ[ledger.ENV_VAR]
        with self.assertRaises(ledger.LedgerError):
            ledger.append_entry(self.path, alert_id="X", decision="d", level="low",
                                score=1, recommended_action="r", rationale="r")

    def test_empty_ledger_fails_verification(self):
        ok, _ = ledger.verify_ledger(self.path)
        self.assertFalse(ok)


class CliTests(unittest.TestCase):
    def test_ingest_and_triage_on_example_file(self):
        examples = Path(__file__).resolve().parent.parent / "examples" / "alerts.jsonl"
        self.assertEqual(main(["ingest", str(examples)]), 0)
        self.assertEqual(main(["triage", str(examples)]), 0)

    def test_triage_writes_json_output(self):
        examples = Path(__file__).resolve().parent.parent / "examples" / "alerts.jsonl"
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "queue.json"
            self.assertEqual(main(["triage", str(examples), "--output", str(out)]), 0)
            queue = json.loads(out.read_text(encoding="utf-8"))
            self.assertTrue(queue)
            self.assertEqual(queue[0]["level"], "critical")
            self.assertTrue(all("breakdown" in q and "explanation" in q for q in queue))

    def test_demo_runs(self):
        self.assertEqual(main(["demo"]), 0)


if __name__ == "__main__":
    unittest.main()
