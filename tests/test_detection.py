import unittest
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

from mini_siem.detection.brute_force import BruteForceRule
from mini_siem.detection.engine import analyze
from mini_siem.detection.off_hours import OffHoursRule
from mini_siem.detection.port_scan import PortScanRule
from mini_siem.detection.sql_injection import SqlInjectionRule
from mini_siem.domain.models import Event, EventType

START = datetime(2026, 12, 20, 9, tzinfo=timezone.utc)
IP = "203.0.113.5"


def login(second, user="root", ok=False, ip=IP):
    kind = EventType.LOGIN_SUCCESS if ok else EventType.LOGIN_FAILED
    return Event(START + timedelta(seconds=second), kind, ip, user=user)


def names(events):
    return [alert.rule for alert in analyze(events, [BruteForceRule()])]


class BruteForceTest(unittest.TestCase):
    def test_below_threshold(self):
        self.assertEqual(names([login(i) for i in range(4)]), [])

    def test_one_alert_per_burst(self):
        self.assertEqual(names([login(i) for i in range(20)]), ["fuerza_bruta"])

    def test_slow_failures_do_not_alert(self):
        self.assertEqual(names([login(i * 120) for i in range(20)]), [])

    def test_failures_from_different_ips_are_not_mixed(self):
        self.assertEqual(names([login(i, ip=f"192.0.2.{i}") for i in range(10)]), [])

    def test_spraying(self):
        self.assertEqual(names([login(i, f"u{i}") for i in range(6)]), ["password_spraying"])

    def test_success_after_attack_is_critical(self):
        events = [login(i) for i in range(6)] + [login(7, ok=True)]
        self.assertEqual(names(events), ["fuerza_bruta", "acceso_tras_fuerza_bruta"])

    def test_user_who_mistypes_once_does_not_alert(self):
        self.assertEqual(names([login(0), login(5, ok=True)]), [])

    def test_second_burst_alerts_again(self):
        events = [login(i) for i in range(6)] + [login(1000 + i) for i in range(6)]
        self.assertEqual(names(events), ["fuerza_bruta", "fuerza_bruta"])


class OffHoursTest(unittest.TestCase):
    def count(self, *hours, rule=None, ok=True):
        # START son las 09:00 UTC.
        events = [login((hour - 9) * 3600, ok=ok) for hour in hours]
        return len(analyze(events, [rule or OffHoursRule(7, 20, timezone.utc)]))

    def test_schedule_limits(self):
        self.assertEqual([self.count(hour) for hour in (6, 7, 19, 20)], [1, 0, 0, 1])

    def test_time_is_converted_to_the_local_zone(self):
        lima = timezone(timedelta(hours=-5))
        # Las 09:00 UTC son las 04:00 en Lima, y las 23:00 UTC son las 18:00.
        self.assertEqual(self.count(9, rule=OffHoursRule(7, 20, lima)), 1)
        self.assertEqual(self.count(23, rule=OffHoursRule(7, 20, lima)), 0)

    def test_night_shift(self):
        counts = [self.count(h, rule=OffHoursRule(22, 6, timezone.utc)) for h in (23, 3, 12)]
        self.assertEqual(counts, [0, 0, 1])

    def test_failed_logins_are_left_to_the_brute_force_rule(self):
        self.assertEqual(self.count(3, ok=False), 0)

    def test_one_alert_per_day(self):
        self.assertEqual(self.count(1, 2, 3), 1)
        self.assertEqual(self.count(3, 27), 2)


class PortScanTest(unittest.TestCase):
    def count(self, attempts):
        events = [
            Event(START + timedelta(seconds=second), EventType.CONNECTION_BLOCKED, ip, port=port)
            for second, port, ip in attempts
        ]
        return len(analyze(events, [PortScanRule()]))

    def test_scan_alerts_once(self):
        self.assertEqual(self.count([(i, i + 1, IP) for i in range(50)]), 1)

    def test_threshold(self):
        self.assertEqual(self.count([(i, i + 1, IP) for i in range(9)]), 0)
        self.assertEqual(self.count([(i, i + 1, IP) for i in range(10)]), 1)

    def test_same_port_many_times_is_not_a_scan(self):
        self.assertEqual(self.count([(i, 443, IP) for i in range(50)]), 0)

    def test_slow_or_distributed_attempts_do_not_alert(self):
        self.assertEqual(self.count([(i * 30, i + 1, IP) for i in range(50)]), 0)
        self.assertEqual(self.count([(i, i + 1, f"192.0.2.{i}") for i in range(50)]), 0)

    def test_second_scan_alerts_again(self):
        attempts = [(i, i + 1, IP) for i in range(12)] + [(500 + i, i + 1, IP) for i in range(12)]
        self.assertEqual(self.count(attempts), 2)


class SqlInjectionTest(unittest.TestCase):
    def detects(self, path):
        event = Event(START, EventType.WEB_REQUEST, IP, path=path, status=200)
        return SqlInjectionRule().process(event) is not None

    def test_attacks(self):
        for payload in (
            "1' OR '1'='1", "1 or 1=1", "1 UNION ALL SELECT a", "1; DROP TABLE x", "1 AND SLEEP(5)",
        ):
            with self.subTest(payload=payload):
                self.assertTrue(self.detects("/p?id=" + quote(payload)))
                self.assertTrue(self.detects("/p?id=" + quote(quote(payload))))

    def test_normal_requests(self):
        for path in ("/buscar?q=union+europea", "/select-ropa", "/p?a=1&b=1", "/q?x=rock+or+pop"):
            with self.subTest(path=path):
                self.assertFalse(self.detects(path))
