#!/usr/bin/env python3
"""Tests for the win_cmd_launch_prefetch rule (Command Prompt Launched)."""

import unittest

from tests import test_lib


class WinCmdLaunchPrefetchRuleTest(test_lib.RuleTestCase):
  """Tests for the win_cmd_launch_prefetch rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['windows', 'win_cmd_launch_prefetch.yml'])
    rows = self._ReadTestData(['windows', 'win_cmd_launch_prefetch.csv'])

    self.assertEqual(len(rows), 1)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
