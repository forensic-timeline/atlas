#!/usr/bin/env python3
"""Tests for the web_scan_dirb rule (Web Requests 404 Response Dirb Scan Detection)."""

import unittest

from tests import test_lib


class WebScanDirbRuleTest(test_lib.RuleTestCase):
  """Tests for the web_scan_dirb rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    # Source:
    #   dataset/linux/sample-for-sigma-rule.csv id 6
    rule = self._LoadRule(['linux', 'debian', 'web', 'web_scan_dirb.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'web', 'web_scan_dirb.csv'])

    self.assertEqual(len(rows), 1)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
