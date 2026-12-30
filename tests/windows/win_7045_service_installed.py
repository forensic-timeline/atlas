#!/usr/bin/env python3
"""Tests for the win_7045_service_installed rule (Windows Service Installed)."""

import unittest

from tests import test_lib


class Win7045ServiceInstalledRuleTest(test_lib.RuleTestCase):
  """Tests for the win_7045_service_installed rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['windows', 'win_7045_service_installed.yml'])
    rows = self._ReadTestData(['windows', 'win_7045_service_installed.csv'])

    self.assertEqual(len(rows), 1)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
