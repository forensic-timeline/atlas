#!/usr/bin/env python3
"""Tests for the win_4800_workstation_locked rule (Windows Workstation Locked)."""

import unittest

from tests import test_lib


class Win4800WorkstationLockedRuleTest(test_lib.RuleTestCase):
  """Tests for the win_4800_workstation_locked rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['windows', 'win_4800_workstation_locked.yml'])
    rows = self._ReadTestData(['windows', 'win_4800_workstation_locked.csv'])

    self.assertEqual(len(rows), 1)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
