#!/usr/bin/env python3
"""Tests for the win_1074_shutdown_restart rule (Windows Shutdown or Restart Initiated)."""

import unittest

from tests import test_lib


class Win1074ShutdownRestartRuleTest(test_lib.RuleTestCase):
  """Tests for the win_1074_shutdown_restart rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['windows', 'win_1074_shutdown_restart.yml'])
    rows = self._ReadTestData(['windows', 'win_1074_shutdown_restart.csv'])

    self.assertEqual(len(rows), 1)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
