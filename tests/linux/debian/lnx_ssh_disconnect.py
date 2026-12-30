#!/usr/bin/env python3
"""Tests for the lnx_ssh_disconnect rule (Linux SSH Disconnect)."""

import unittest

from tests import test_lib


class LnxSshDisconnectRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_ssh_disconnect rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_ssh_disconnect.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'lnx_ssh_disconnect.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testMatchOtherFormat(self):
    """Tests the format of organization-y."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_ssh_disconnect.yml'])

    rows = [
        ['2025-04-29T05:34:32.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[sshd] [943296]: Received disconnect from 255.255.255.57 port 35210:11: disconnected by user',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\auth.log',
         '-'],
        ['2025-04-29T05:34:32.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[sshd] [943296]: Disconnected from user root 255.255.255.57 port 35210',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\auth.log',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testNoMatchPreauth(self):
    """Tests connections that end before the login."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_ssh_disconnect.yml'])

    rows = [
        ['2025-04-29T06:45:15.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[sshd] [967520]: Received disconnect from 5.151.238.7 port 43440:11: disconnected by user [preauth]',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\auth.log',
         '-'],
        ['2025-04-29T05:29:23.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[sshd] [942233]: Received disconnect from 71.106.88.51 port 41572:11: Bye Bye [preauth]',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\auth.log',
         '-'],
        ['2025-04-29T05:31:55.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[sshd] [942694]: Disconnected from authenticating user root 5.137.155.78 port 29316 [preauth]',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\auth.log',
         '-'],
        ['2025-05-26T03:08:38.844421+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [sshd  pid: 11155] Disconnected from invalid user admin 127.0.0.1 port 56486 [preauth]',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system.journal',
         '-'],
        ['2025-04-29T05:28:00.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[sshd] [941923]: Connection closed by authenticating user root 71.238.128.110 port 43870 [preauth]',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\auth.log',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
