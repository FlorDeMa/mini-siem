import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from mini_siem.cli import _detect
from mini_siem.panel.report import BUCKETS, build_report
from mini_siem.panel.site import write_site
from mini_siem.simulator.generator import write_logs

LIMA = timezone(timedelta(hours=-5))
START = datetime(2026, 12, 20, tzinfo=LIMA)


class PanelTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as directory:
            result, alerts = _detect(write_logs(Path(directory), START), (7, 20), LIMA)
        cls.report = build_report(result.events, alerts, (7, 20), LIMA, simulated=True)

    def test_alerts_are_grouped_by_ip_with_the_worst_first(self):
        cases = self.report["cases"]
        self.assertEqual(len(cases), 5)
        self.assertEqual(cases[0]["severity"], "critical")
        self.assertEqual(sum(len(case["alerts"]) for case in cases), self.report["alertCount"])

    def test_times_use_the_server_clock(self):
        self.assertEqual(self.report["date"], "2026-12-20")
        self.assertEqual(self.report["cases"][0]["time"], 14 * 3600 + 11 * 60 + 10)

    def test_activity_counts_every_event(self):
        self.assertEqual(len(self.report["activity"]), BUCKETS)
        self.assertEqual(sum(self.report["activity"]), self.report["eventCount"])

    def test_normal_users_are_not_included(self):
        self.assertNotIn("192.0.2.", json.dumps(self.report))

    def test_no_events(self):
        with self.assertRaises(ValueError):
            build_report([], [], (7, 20), LIMA, simulated=False)

    def test_site_is_complete_and_loads_nothing_external(self):
        with tempfile.TemporaryDirectory() as directory:
            write_site(self.report, Path(directory))
            names = {path.name for path in Path(directory).iterdir()}
            page = (Path(directory) / "index.html").read_text(encoding="utf-8")
        self.assertLessEqual({"index.html", "styles.css", "app.js", "datos.json"}, names)
        self.assertIn("Content-Security-Policy", page)
        self.assertNotIn("https://", page)
