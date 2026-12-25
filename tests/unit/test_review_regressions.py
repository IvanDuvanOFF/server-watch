"""TC-43: assert the journal command requests complete field export."""
import unittest
from unittest.mock import patch

from tests.fixtures.helpers import T
from server_watch import journal


class CommandRegressionTests(unittest.TestCase):
    def test_tc43_full_field_export_flag(self):
        class CapturedCommand(Exception):
            pass

        calls = []

        def capture(command, **kwargs):
            calls.append(tuple(command))
            raise CapturedCommand()

        with patch.object(journal.subprocess, "Popen", side_effect=capture):
            iterator = journal.stream("ssh", since=T - 100, until=T,
                                      cursor="saved-cursor", deadline=1)
            with self.assertRaises(CapturedCommand):
                next(iterator)
        self.assertEqual(len(calls), 1)
        self.assertIn("--all", calls[0])

