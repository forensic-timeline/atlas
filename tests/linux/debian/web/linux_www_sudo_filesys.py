#!/usr/bin/env python3
"""Tests for the linux_www_sudo_filesys rule (Sudo File System Command Executed from Web Directory)."""

import unittest

from tests import test_lib


class LinuxWwwSudoFilesysRuleTest(test_lib.RuleTestCase):
  """Tests for the linux_www_sudo_filesys rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    # Source:
    #   dataset/linux/full/timeline_full.csv id 758251 (https://zenodo.org/records/15708611)
    rule = self._LoadRule(['linux', 'debian', 'web', 'linux_www_sudo_filesys.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'web', 'linux_www_sudo_filesys.csv'])

    self.assertEqual(len(rows), 1)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
