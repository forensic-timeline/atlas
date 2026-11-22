#!/usr/bin/env python3
"""Tests for the linux_www_sudo rule (Sudo Command Executed in Web Directory)."""

import unittest

from tests import test_lib


class LinuxWwwSudoRuleTest(test_lib.RuleTestCase):
  """Tests for the linux_www_sudo rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    # Source:
    #   dataset/linux/sample-for-sigma-rule.csv id 32
    #   dataset/linux/full/timeline_full.csv id 758251 (https://zenodo.org/records/15708611)
    rule = self._LoadRule(['linux', 'debian', 'web', 'linux_www_sudo.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'web', 'linux_www_sudo.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
