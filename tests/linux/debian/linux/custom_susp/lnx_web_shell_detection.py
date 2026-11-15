#!/usr/bin/env python3
"""Tests for the lnx_web_shell_detection rule (Web Shell Detection)."""

import unittest

from tests import test_lib


class LnxWebShellDetectionRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_web_shell_detection rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_web_shell_detection.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'linux', 'custom_susp', 'lnx_web_shell_detection.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
