#!/usr/bin/env python3
"""Tests for the web_cyberpanel_login rule (Login Cyberpanel Attempts)."""

import unittest

from tests import test_lib


class WebCyberpanelLoginRuleTest(test_lib.RuleTestCase):
  """Tests for the web_cyberpanel_login rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    # Source:
    #   dataset/linux/sample-for-sigma-rule.csv id 42
    rule = self._LoadRule(['linux', 'debian', 'web', 'web_cyberpanel_login.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'web', 'web_cyberpanel_login.csv'])

    self.assertEqual(len(rows), 1)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
