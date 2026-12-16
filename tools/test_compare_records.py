"""Command-line regression tests for comparing decoded records."""

import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest


ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "examples/weather-station.records.jsonl"
CAPTURE = ROOT / "examples/weather-station.pcap"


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


@unittest.skipUnless(os.environ.get("FIRST_BITE_TEST_MIND"), "set FIRST_BITE_TEST_MIND to a built mind")
class CompareCaptureTest(unittest.TestCase):
    def setUp(self):
        self.command = [
            sys.executable, str(ROOT / "tools/compare-records.py"),
            "--mind", os.environ["FIRST_BITE_TEST_MIND"],
            "--dictionary", str(ROOT / "dictionaries/weather-station"),
        ]

    def test_capture_against_capture(self):
        result = subprocess.run(
            [*self.command, "--key", "timestamp.secs_since_epoch", f"pcap:{CAPTURE}", f"pcap:{CAPTURE}"],
            capture_output=True, text=True, timeout=15, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_live_and_mixed_sources(self):
        capture = CAPTURE.read_bytes()
        header_size = 24
        frame_start = header_size + 16
        frame_size = struct.unpack_from("<I", capture, header_size + 8)[0]
        frame = capture[frame_start:frame_start + frame_size]
        self.assertGreater(len(frame), 0)
        with tempfile.TemporaryDirectory() as work:
            pcap = Path(work) / "single.pcap"
            pcap.write_bytes(capture[:frame_start + frame_size])
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                for live_count in (2, 1):
                    with self.subTest(live_count=live_count), tempfile.TemporaryDirectory(dir=work) as spool:
                        reservations = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(live_count)]
                        addresses = []
                        for reserved in reservations:
                            with reserved:
                                reserved.bind(("127.0.0.1", 0))
                                addresses.append(reserved.getsockname())
                        sources = [f"mock:{host}:{port}" for host, port in addresses]
                        if live_count == 1:
                            sources.append(f"pcap:{pcap}")
                        env = dict(os.environ, TMPDIR=spool, TEMP=spool, TMP=spool)
                        command = [
                            *self.command, "--key", "message_type", "--capture-seconds", "3", *sources,
                        ]
                        with subprocess.Popen(command, env=env, stdout=subprocess.PIPE,
                                              stderr=subprocess.PIPE, text=True) as process:
                            try:
                                deadline = time.monotonic() + 8
                                while len(list(Path(spool).glob("*/*.jsonl"))) < 2:
                                    if process.poll() is not None or time.monotonic() > deadline:
                                        self.fail("mind sources did not become ready")
                                    time.sleep(0.02)
                                for address in addresses:
                                    sender.sendto(frame, address)
                                stdout, stderr = process.communicate(timeout=10)
                                self.assertEqual(process.returncode, 0, stderr)
                                self.assertEqual(json.loads(stdout)["dictionary"], ["weather-station", "1.0.0"])
                            finally:
                                if process.poll() is None:
                                    process.kill()


if __name__ == "__main__":
    unittest.main()
