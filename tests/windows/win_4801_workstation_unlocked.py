#!/usr/bin/env python3
"""Tests for the win_4801_workstation_unlocked rule (Windows Workstation Unlocked)."""

import unittest

from tests import test_lib


class Win4801WorkstationUnlockedRuleTest(test_lib.RuleTestCase):
  """Tests for the win_4801_workstation_unlocked rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['windows', 'win_4801_workstation_unlocked.yml'])
    rows = self._ReadTestData(['windows', 'win_4801_workstation_unlocked.csv'])

    self.assertEqual(len(rows), 1)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
