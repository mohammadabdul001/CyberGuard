import json
import tempfile
import unittest
from pathlib import Path

from advanced_detection import (
    analyze_process_and_network_behavior,
    create_file_baseline,
    check_file_integrity,
)


class AdvancedDetectionTests(unittest.TestCase):
    def test_temp_path_process_is_flagged(self):
        alerts = analyze_process_and_network_behavior(
            [],
            [{"pid": 77, "name": "unknown.exe", "exe": r"C:\Users\demo\AppData\Local\Temp\unknown.exe"}],
        )
        self.assertTrue(any("writable location" in a["title"] for a in alerts))


    def test_linux_tmp_path_is_flagged(self):
        alerts = analyze_process_and_network_behavior(
            [],
            [{"pid": 78, "name": "unknown", "exe": "/tmp/unknown"}],
        )
        self.assertTrue(any("writable location" in a["title"] for a in alerts))

    def test_many_public_destinations_are_flagged(self):
        connections = [
            {
                "status": "ESTABLISHED",
                "pid": 88,
                "remote": {"ip": f"8.8.{i}.1"},
            }
            for i in range(12)
        ]
        alerts = analyze_process_and_network_behavior(
            connections, [{"pid": 88, "name": "sample.exe"}]
        )
        self.assertTrue(any("many public IP" in a["title"] for a in alerts))

    def test_file_integrity_baseline_detects_change(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            monitored = root / "important.txt"
            baseline = root / "baseline.json"
            monitored.write_text("approved", encoding="utf-8")

            result = create_file_baseline([monitored], baseline)
            self.assertTrue(result["success"])
            self.assertEqual(check_file_integrity([monitored], baseline)["status"], "clean")

            monitored.write_text("changed", encoding="utf-8")
            result = check_file_integrity([monitored], baseline)
            self.assertEqual(result["status"], "changed")
            self.assertEqual(result["modified"][0]["reason"], "content_changed")


if __name__ == "__main__":
    unittest.main()
