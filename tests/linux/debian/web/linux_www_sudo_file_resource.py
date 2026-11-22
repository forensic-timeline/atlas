#!/usr/bin/env python3
"""Tests for the linux_www_sudo_file_resource rule (Sudo File Resource Command Executed from Web Directory)."""

import unittest

from tests import test_lib


class LinuxWwwSudoFileResourceRuleTest(test_lib.RuleTestCase):
  """Tests for the linux_www_sudo_file_resource rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    # Synthetic test data: the artifact is not in the datasets; the row follows the
    # Plaso format of real rows of the same parser.
    rule = self._LoadRule(['linux', 'debian', 'web', 'linux_www_sudo_file_resource.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'web', 'linux_www_sudo_file_resource.csv'])

    self.assertEqual(len(rows), 1)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
