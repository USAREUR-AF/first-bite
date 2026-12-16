"""Command-line regression tests for comparing decoded records."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "examples/weather-station.records.jsonl"


class CompareRecordsTest(unittest.TestCase):
    def run_comparison(self, candidate, *options):
        return subprocess.run(
            [sys.executable, str(ROOT / "tools/compare-records.py"), str(SAMPLE),
             str(candidate), *options],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_reports_all_difference_categories(self):
        records = [json.loads(line) for line in SAMPLE.read_text(encoding="utf-8").splitlines()]
        records[0]["message"]["uptime"] += 1
        records[1]["timestamp"]["nanos_since_epoch"] = 250_000_000
        records[4]["timestamp"]["secs_since_epoch"] += 10
        with tempfile.TemporaryDirectory() as work:
            candidate = Path(work) / "candidate.jsonl"
            candidate.write_text(
                "\n".join(json.dumps(records[index]) for index in (1, 0, 2, 4)),
                encoding="utf-8-sig",
            )
            result = self.run_comparison(
                candidate, "--key", "timestamp.secs_since_epoch", "--late-ms", "100"
            )
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(len(report["missing"]), 2)
        self.assertEqual(len(report["extra"]), 1)
        self.assertEqual(len(report["reordered"]), 2)
        self.assertEqual(report["late"][0]["delay_ns"], 250_000_000)
        self.assertEqual(report["changed"][0]["fields"][0]["path"], ["uptime"])

    def test_distinguishes_a_match_from_invalid_input(self):
        match = self.run_comparison(SAMPLE, "--key", "timestamp.secs_since_epoch")
        self.assertEqual(match.returncode, 0, match.stderr)
        duplicate = self.run_comparison(SAMPLE, "--key", "message_type")
        self.assertEqual(duplicate.returncode, 2, duplicate.stderr)
        self.assertIn("duplicate key", duplicate.stderr)


if __name__ == "__main__":
    unittest.main()
