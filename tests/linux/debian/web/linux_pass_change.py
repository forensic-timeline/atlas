#!/usr/bin/env python3
"""Tests for the linux_pass_change rule (Password Change Activity)."""

import unittest

from tests import test_lib


class LinuxPassChangeRuleTest(test_lib.RuleTestCase):
  """Tests for the linux_pass_change rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    # Source:
    #   dataset/linux/sample-for-sigma-rule.csv id 44
    #   dataset/linux/activities/06-user_creation_modification.csv id 85 (https://zenodo.org/records/15708611)
    rule = self._LoadRule(['linux', 'debian', 'web', 'linux_pass_change.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'web', 'linux_pass_change.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
