#!/usr/bin/env python3
"""Tests for the linux_www_sudo_read rule (Sudo Read Command Executed from Web Directory)."""

import unittest

from tests import test_lib


class LinuxWwwSudoReadRuleTest(test_lib.RuleTestCase):
  """Tests for the linux_www_sudo_read rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    # Source:
    #   dataset/linux/sample-for-sigma-rule.csv id 34
    rule = self._LoadRule(['linux', 'debian', 'web', 'linux_www_sudo_read.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'web', 'linux_www_sudo_read.csv'])

    self.assertEqual(len(rows), 1)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
