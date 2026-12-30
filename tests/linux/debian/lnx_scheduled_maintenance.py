#!/usr/bin/env python3
"""Tests for the lnx_scheduled_maintenance rule (Linux Scheduled System Maintenance)."""

import unittest

from tests import test_lib


class LnxScheduledMaintenanceRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_scheduled_maintenance rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_scheduled_maintenance.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'lnx_scheduled_maintenance.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
