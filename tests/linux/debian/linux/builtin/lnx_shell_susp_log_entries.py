#!/usr/bin/env python3
"""Tests for the lnx_shell_susp_log_entries rule (Suspicious Log Entries)."""

import unittest

from tests import test_lib


class LnxShellSuspLogEntriesRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_shell_susp_log_entries rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'builtin', 'lnx_shell_susp_log_entries.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'linux', 'builtin', 'lnx_shell_susp_log_entries.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
