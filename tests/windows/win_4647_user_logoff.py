#!/usr/bin/env python3
"""Tests for the win_4647_user_logoff rule (Windows User Initiated Logoff)."""

import unittest

from tests import test_lib


class Win4647UserLogoffRuleTest(test_lib.RuleTestCase):
  """Tests for the win_4647_user_logoff rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['windows', 'win_4647_user_logoff.yml'])
    rows = self._ReadTestData(['windows', 'win_4647_user_logoff.csv'])

    self.assertEqual(len(rows), 1)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
