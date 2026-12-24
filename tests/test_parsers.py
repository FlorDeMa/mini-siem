import unittest

from mini_siem.domain.models import EventType
from mini_siem.parsers.reader import MAX_LINE_LENGTH, parse_line

SSH = "2026-12-20T10:00:00+00:00 srv sshd[10]: "


class SshParserTest(unittest.TestCase):
    def test_failed_login(self):
        event = parse_line(
            SSH + "Failed password for invalid user admin from 203.0.113.5 port 4000 ssh2"
        )
        self.assertEqual(event.type, EventType.LOGIN_FAILED)
        self.assertEqual((event.user, event.source_ip), ("admin", "203.0.113.5"))

    def test_successful_login_with_key(self):
        event = parse_line(
            SSH + "Accepted publickey for ana from 2001:db8::1 port 22 ssh2: ED25519 SHA256:x"
        )
        self.assertEqual(event.type, EventType.LOGIN_SUCCESS)
        self.assertEqual(event.source_ip, "2001:db8::1")

    def test_original_line_is_kept(self):
        line = SSH + "Failed password for ana from 192.0.2.1 port 1 ssh2"
        self.assertEqual(parse_line(line).raw, line)

    def test_username_cannot_spoof_the_ip(self):
        event = parse_line(
            SSH + "Failed password for invalid user x from 192.0.2.1 port 1 ssh2"
            " from 203.0.113.5 port 4000 ssh2"
        )
        self.assertEqual(event.source_ip, "203.0.113.5")


class WebParserTest(unittest.TestCase):
    def test_request(self):
        event = parse_line(
            '198.51.100.7 - - [20/Dec/2026:10:00:00 +0000] "GET /a?id=1 HTTP/1.1" 200 12 "-" "x"'
        )
        self.assertEqual((event.path, event.status), ("/a?id=1", 200))
        self.assertEqual(event.timestamp.month, 12)


FIREWALL = "2026-12-20T10:00:00+00:00 srv kernel: [UFW BLOCK] IN=eth0 OUT= "


class FirewallParserTest(unittest.TestCase):
    def test_blocked_connection(self):
        for prefix in (FIREWALL, FIREWALL.replace("kernel: ", "kernel: [ 123.456] ")):
            event = parse_line(prefix + "SRC=203.0.113.9 DST=192.0.2.1 PROTO=TCP SPT=4 DPT=22")
            self.assertEqual(event.type, EventType.CONNECTION_BLOCKED)
            self.assertEqual((event.source_ip, event.port), ("203.0.113.9", 22))

    def test_traffic_without_a_valid_port_is_ignored(self):
        for fields in ("PROTO=ICMP TYPE=8", "PROTO=ICMP [PROTO=UDP DPT=53]", "PROTO=TCP DPT=70000"):
            with self.subTest(fields=fields):
                self.assertIsNone(parse_line(FIREWALL + "SRC=203.0.113.9 DST=192.0.2.1 " + fields))


class InvalidInputTest(unittest.TestCase):
    def test_invalid_lines_are_ignored(self):
        for line in (
            "texto cualquiera",
            SSH + "Failed password for ana from 999.1.1.1 port 1 ssh2",
            "ayer srv sshd[1]: Failed password for ana from 192.0.2.1 port 1 ssh2",
            '192.0.2.1 - - [99/Xxx/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 1',
            "a" * (MAX_LINE_LENGTH + 1),
        ):
            with self.subTest(line=line[:40]):
                self.assertIsNone(parse_line(line))


if __name__ == "__main__":
    unittest.main()
