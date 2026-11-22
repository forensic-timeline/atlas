#!/usr/bin/env python3
"""Tests for the web_req_suspicious_ua rule (HTTP Request with Suspicious User Agent)."""

import unittest

from tests import test_lib


class WebReqSuspiciousUaRuleTest(test_lib.RuleTestCase):
  """Tests for the web_req_suspicious_ua rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    # Source:
    #   dataset/linux/sample-for-sigma-rule.csv id 10
    #   dataset/linux/activities/08-web_shell.csv id 2 (https://zenodo.org/records/15708611)
    rule = self._LoadRule(['linux', 'debian', 'web', 'web_req_suspicious_ua.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'web', 'web_req_suspicious_ua.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
