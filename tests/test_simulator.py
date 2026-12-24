import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from mini_siem.parsers.reader import read_files
from mini_siem.simulator.generator import generate, write_logs

START = datetime(2026, 12, 20, 10, tzinfo=timezone.utc)


class SimulatorTest(unittest.TestCase):
    def test_same_seed_gives_same_logs(self):
        self.assertEqual(generate(START, 1), generate(START, 1))

    def test_every_line_can_be_read_in_order(self):
        with tempfile.TemporaryDirectory() as directory:
            result = read_files(write_logs(Path(directory), START))
        self.assertEqual(result.ignored_lines, 0)
        self.assertEqual(len(result.events), 40 + 150 + 30 + 13 + 8 + 3 + 15 + 1)
        times = [event.timestamp for event in result.events]
        self.assertEqual(times, sorted(times))
