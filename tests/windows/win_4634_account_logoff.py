#!/usr/bin/env python3
"""Tests for the win_4634_account_logoff rule (Windows Account Logged Off)."""

import unittest

from tests import test_lib


class Win4634AccountLogoffRuleTest(test_lib.RuleTestCase):
  """Tests for the win_4634_account_logoff rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['windows', 'win_4634_account_logoff.yml'])
    rows = self._ReadTestData(['windows', 'win_4634_account_logoff.csv'])

    self.assertEqual(len(rows), 1)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
