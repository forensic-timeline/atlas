#!/usr/bin/env python3
"""Tests for the lnx_ssh_login rule (Linux SSH Login)."""

import unittest

from tests import test_lib


class LnxSshLoginRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_ssh_login rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_ssh_login.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'lnx_ssh_login.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testMatchOtherFormats(self):
    """Tests the journal and the format of organization-y."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_ssh_login.yml'])

    rows = [
        ['2025-05-26T03:06:16.629685+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [sshd  pid: 10826] Accepted password for testuser from 127.0.0.1 port 35546 ssh2',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system.journal',
         '-'],
        ['2025-04-29T05:34:30.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[sshd] [943296]: Accepted password for root from 255.255.255.57 port 35210 ssh2',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\auth.log',
         '-'],
        ['2025-10-07T11:41:12.000000+00:00',
         'Content Modification Time',
         'LOG',
         'SSH Log',
         'Successful login of user: user2 from 71.188.207.22:50300 using authentication method: publickey ssh pid: 23791',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\auth.log',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testNoMatchFailed(self):
    """Tests failed logins."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_ssh_login.yml'])

    rows = [
        ['2025-04-29T05:29:22.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[sshd] [942233]: Failed password for invalid user admin from 71.106.88.51 port 41572 ssh2',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\auth.log',
         '-'],
        ['2025-04-12T11:37:00.176978+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[sshd  pid: 22126] Failed password for root from 127.0.0.1 port 48562 ssh2',
         'text/syslog',
         'GZIP:/var/log/auth.log.3.gz',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
