#!/usr/bin/env python3
"""Tests for the lnx_rtkit_scheduling rule (Linux Realtime Scheduling)."""

import unittest

from tests import test_lib


class LnxRtkitSchedulingRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_rtkit_scheduling rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_rtkit_scheduling.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'lnx_rtkit_scheduling.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
