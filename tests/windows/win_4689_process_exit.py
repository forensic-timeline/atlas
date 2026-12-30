#!/usr/bin/env python3
"""Tests for the win_4689_process_exit rule (Windows Process Exited)."""

import unittest

from tests import test_lib


class Win4689ProcessExitRuleTest(test_lib.RuleTestCase):
  """Tests for the win_4689_process_exit rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['windows', 'win_4689_process_exit.yml'])
    rows = self._ReadTestData(['windows', 'win_4689_process_exit.csv'])

    self.assertEqual(len(rows), 1)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
