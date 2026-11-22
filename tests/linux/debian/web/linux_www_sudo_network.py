#!/usr/bin/env python3
"""Tests for the linux_www_sudo_network rule (Sudo Network Command Executed from Web Directory)."""

import unittest

from tests import test_lib


class LinuxWwwSudoNetworkRuleTest(test_lib.RuleTestCase):
  """Tests for the linux_www_sudo_network rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    # Source:
    #   dataset/linux/sample-for-sigma-rule.csv id 35
    rule = self._LoadRule(['linux', 'debian', 'web', 'linux_www_sudo_network.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'web', 'linux_www_sudo_network.csv'])

    self.assertEqual(len(rows), 1)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
