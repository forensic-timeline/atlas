#!/usr/bin/env python3
"""Tests for the win_7040_service_start_type_changed rule (Windows Service Start Type Changed)."""

import unittest

from tests import test_lib


class Win7040ServiceStartTypeChangedRuleTest(test_lib.RuleTestCase):
  """Tests for the win_7040_service_start_type_changed rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['windows', 'win_7040_service_start_type_changed.yml'])
    rows = self._ReadTestData(['windows', 'win_7040_service_start_type_changed.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
