#!/usr/bin/env python3
"""Tests for the win_4778_session_reconnected rule (Windows Session Reconnected)."""

import unittest

from tests import test_lib


class Win4778SessionReconnectedRuleTest(test_lib.RuleTestCase):
  """Tests for the win_4778_session_reconnected rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['windows', 'win_4778_session_reconnected.yml'])
    rows = self._ReadTestData(['windows', 'win_4778_session_reconnected.csv'])

    self.assertEqual(len(rows), 1)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
