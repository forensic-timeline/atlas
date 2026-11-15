#!/usr/bin/env python3
"""Tests for the win_4688_process_creation rule (New Process Created)."""

import unittest

from tests import test_lib


class Win4688ProcessCreationRuleTest(test_lib.RuleTestCase):
  """Tests for the win_4688_process_creation rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['windows', 'win_4688_process_creation.yml'])
    rows = self._ReadTestData(['windows', 'win_4688_process_creation.csv'])

    self.assertEqual(len(rows), 1)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
