#!/usr/bin/env python3
"""Tests for the lnx_sudo_command rule (Linux Sudo Command)."""

import unittest

from tests import test_lib


class LnxSudoCommandRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_sudo_command rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_sudo_command.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'lnx_sudo_command.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testNoMatch(self):
    """Tests a refused attempt."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_sudo_command.yml'])

    # not in the dataset, written after the format of the log
    rows = [
        ['2025-05-26T02:26:36.554498+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[sudo]    kenny : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/kenny ; USER=root ; COMMAND=/usr/bin/apt-get update',
         'text/syslog',
         'EXT:/var/log/auth.log.1',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
