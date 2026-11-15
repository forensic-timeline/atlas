#!/usr/bin/env python3
"""Tests for the lnx_user_add rule (Linux User Add Activity)."""

import unittest

from tests import test_lib


class LnxUserAddRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_user_add rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_user_add.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'linux', 'custom_susp', 'lnx_user_add.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testNoMatch(self):
    """Tests that a sudo command merely mentioning useradd does not match."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_user_add.yml'])

    # Source: dataset/linux/activities/06-user_creation_modification.csv
    # (https://zenodo.org/records/15708611): grep for "useradd" in auth.log,
    # the executed program is grep, not useradd.
    rows = [
        ['2025-05-26T03:00:50.187501+00:00', 'Content Modification Time', 'LOG',
         'Systemd journal',
         'kuncen [sudo  pid: 10656]    kenny : TTY=pts/0 ; PWD=/home/kenny ; '
         'USER=root ; COMMAND=/usr/bin/grep -E \'useradd|new user|new account|'
         'added.*group\' /var/log/auth.log',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/user-1000.journal',
         '-'],
        ['2025-05-26T03:00:50.187732+00:00', 'Content Modification Time', 'LOG',
         'Log File',
         '[sudo] kenny : TTY=pts/0 ; PWD=/home/kenny ; USER=root ; '
         'COMMAND=/usr/bin/grep -E \'useradd|new user|new account|added.*group\' '
         '/var/log/auth.log',
         'text/syslog', 'EXT:/var/log/auth.log.1', '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
