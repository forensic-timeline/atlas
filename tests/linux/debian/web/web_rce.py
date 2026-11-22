#!/usr/bin/env python3
"""Tests for the web_rce rule (Remote Code Execution)."""

import unittest

from tests import test_lib


class WebRceRuleTest(test_lib.RuleTestCase):
  """Tests for the web_rce rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    # Source:
    #   dataset/linux/activities/08-web_shell.csv id 1 (https://zenodo.org/records/15708611)
    #   dataset/linux/activities/08-web_shell.csv id 2 (https://zenodo.org/records/15708611)
    rule = self._LoadRule(['linux', 'debian', 'web', 'web_rce.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'web', 'web_rce.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
