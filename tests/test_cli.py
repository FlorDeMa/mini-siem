import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from mini_siem.cli import _safe, main


class CliTest(unittest.TestCase):
    def test_demo_finds_the_simulated_attacks(self):
        output = io.StringIO()
        with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stdout(output):
            self.assertEqual(main(["demo", "--dir", directory]), 0)
        text = output.getvalue()
        self.assertIn("Alertas: 8", text)
        for technique in ("T1110.001", "T1110.003", "T1078", "T1190", "T1046"):
            self.assertIn(technique, text)

    def test_invalid_options_are_rejected(self):
        for option in (["--horario", "7"], ["--horario", "8-8"], ["--utc", "nan"], ["--utc", "99"]):
            with self.subTest(option=option), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    main(["analizar", "x.log", *option])

    def test_missing_file(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(["analizar", str(Path("no-existe.log"))]), 1)

    def test_terminal_escape_codes_are_removed(self):
        self.assertNotIn("\x1b", _safe("a\x1b[2Jb"))
