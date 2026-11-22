#!/usr/bin/env python3
"""Tests for the linux_login_attempt rule (SSH Failed Login Attempt)."""

import unittest

from tests import test_lib


class LinuxLoginAttemptRuleTest(test_lib.RuleTestCase):
  """Tests for the linux_login_attempt rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    # Source:
    #   dataset/linux/sample-for-sigma-rule.csv id 43
    #   dataset/linux/activities/07-user_authentication.csv id 275 (https://zenodo.org/records/15708611)
    rule = self._LoadRule(['linux', 'debian', 'web', 'linux_login_attempt.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'web', 'linux_login_attempt.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
