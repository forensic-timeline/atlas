#!/usr/bin/env python3
"""Tests for the win_4608_windows_startup rule (Windows Startup)."""

import unittest

from tests import test_lib


class Win4608WindowsStartupRuleTest(test_lib.RuleTestCase):
  """Tests for the win_4608_windows_startup rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['windows', 'win_4608_windows_startup.yml'])
    rows = self._ReadTestData(['windows', 'win_4608_windows_startup.csv'])

    self.assertEqual(len(rows), 1)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
