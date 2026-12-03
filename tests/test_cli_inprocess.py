import contextlib
import io
import unittest
from pathlib import Path
from unittest.mock import patch
from changequorum.cli import main
from changequorum.model import InputError

ROOT=Path(__file__).resolve().parents[1]

class CLIInProcessTests(unittest.TestCase):
    def test_formats(self):
        for fmt in ('text','json','sarif'):
            with self.subTest(fmt=fmt), contextlib.redirect_stdout(io.StringIO()) as out:
                code=main(['audit','--policy',str(ROOT/'examples/policy.json'),'--plan',str(ROOT/'examples/candidate.json'),'--format',fmt])
                self.assertEqual(code,1)
                self.assertTrue(out.getvalue())
    def test_operational_failure(self):
        for error in (InputError('safe reason'), OSError('sensitive path')):
            with patch('changequorum.cli.load',side_effect=error), contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(main(['audit','--policy','p','--plan','c']),2)
                self.assertNotIn('sensitive path',err.getvalue())
    def test_compare(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code=main(['compare','--policy',str(ROOT/'examples/policy.json'),'--plan',str(ROOT/'examples/candidate.json'),'--baseline',str(ROOT/'examples/baseline.json')])
            self.assertEqual(code,1)
            self.assertIn('9 findings',out.getvalue())
