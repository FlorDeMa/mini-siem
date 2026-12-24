import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from mini_siem.cli import _detect
from mini_siem.panel.report import _RULES, build_report
from mini_siem.panel.site import _ASSETS, write_site
from mini_siem.simulator.generator import write_logs

LIMA = timezone(timedelta(hours=-5))
START = datetime(2026, 12, 20, tzinfo=LIMA)


class PanelTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as directory:
            result, alerts = _detect(write_logs(Path(directory), START), (7, 20), LIMA)
        cls.report = build_report(result.events, alerts, LIMA, simulated=True)

    def test_alerts_are_grouped_by_ip_with_the_worst_first(self):
        cases = self.report["cases"]
        self.assertEqual(len(cases), 5)
        self.assertEqual(cases[0]["title"], "Entraron en la cuenta root")

    def test_times_use_the_server_clock(self):
        self.assertEqual(self.report["firstDay"], "2026-12-20")
        self.assertEqual(self.report["cases"][0]["time"], "2026-12-20T14:11:10")

    def test_steps_tell_the_attack_in_order(self):
        steps = self.report["cases"][0]["steps"]
        self.assertEqual([step["time"][-8:] for step in steps], ["14:10:00", "14:10:20", "14:11:10"])
        techniques = [step["technique"]["id"] for step in steps if "technique" in step]
        self.assertEqual(techniques, ["T1110.001", "T1078"])

    def test_log_marks_the_line_where_they_got_in(self):
        log = self.report["cases"][0]["log"]
        self.assertEqual([entry["entered"] for entry in log], [False] * 12 + [True])
        self.assertIn("Accepted password for root", log[-1]["line"])

    def test_normal_users_are_not_included(self):
        logs = [entry["line"] for case in self.report["cases"] for entry in case["log"]]
        self.assertFalse([line for line in logs if "192.0.2." in line.replace("DST=192.0.2.1 ", "")])

    def test_every_rule_has_a_drawing(self):
        page = (_ASSETS / "index.html").read_text(encoding="utf-8")
        for rule in _RULES:
            self.assertIn(f'<symbol id="{rule}"', page)

    def test_no_events(self):
        with self.assertRaises(ValueError):
            build_report([], [], LIMA, simulated=False)

    def test_site_is_complete_and_loads_nothing_external(self):
        with tempfile.TemporaryDirectory() as directory:
            write_site(self.report, Path(directory))
            names = {path.name for path in Path(directory).iterdir()}
            page = (Path(directory) / "index.html").read_text(encoding="utf-8")
            data = json.loads((Path(directory) / "datos.json").read_text(encoding="utf-8"))
        self.assertLessEqual({"index.html", "styles.css", "app.js", "datos.json"}, names)
        self.assertEqual(data, self.report)
        self.assertIn("Content-Security-Policy", page)
        self.assertNotIn("https://", page)
