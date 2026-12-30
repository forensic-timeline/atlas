#!/usr/bin/env python3
"""Tests for the win_4779_session_disconnected rule (Windows Session Disconnected)."""

import unittest

from tests import test_lib


class Win4779SessionDisconnectedRuleTest(test_lib.RuleTestCase):
  """Tests for the win_4779_session_disconnected rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['windows', 'win_4779_session_disconnected.yml'])
    rows = self._ReadTestData(['windows', 'win_4779_session_disconnected.csv'])

    self.assertEqual(len(rows), 1)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
