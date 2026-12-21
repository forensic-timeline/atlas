#!/usr/bin/env python3
"""Tests for the lnx_sshd_service rule (Linux SSH Server Start and Stop)."""

import unittest

from tests import test_lib


class LnxSshdServiceRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_sshd_service rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_sshd_service.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'linux', 'custom_susp', 'lnx_sshd_service.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testMatchSystemd(self):
    """Tests the systemd lines of ssh.service (OpenBSD Secure Shell server)."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_sshd_service.yml'])

    # Source: AIT-LDS v2 fox syslog.
    syslog = 'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.5'
    rows = [
        ['2022-01-15T06:28:42.000000+00:00', 'Content Modification Time', 'LOG',
         'Log File', '[systemd  pid: 1] Stopping OpenBSD Secure Shell server...',
         'text/syslog_traditional', syslog, '-'],
        ['2022-01-15T06:28:43.000000+00:00', 'Content Modification Time', 'LOG',
         'Log File', '[systemd  pid: 1] Started OpenBSD Secure Shell server.',
         'text/syslog_traditional', syslog, '-']]

    self.CheckRuleMatches(rule, rows)

  def testNoMatch(self):
    """Tests that other sshd lines and the ssh.socket line do not match."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_sshd_service.yml'])

    # Source: dataset/linux/full/timeline_full.csv (https://zenodo.org/records/15708611).
    rows = [
        ['2025-04-12T12:13:47.840435+00:00', 'Content Modification Time', 'LOG',
         'Log File',
         '[sshd  pid: 19142] Received signal 15; terminating.',
         'text/syslog', 'GZIP:/var/log/auth.log.3.gz', '-'],
        ['2025-04-12T06:02:17.902258+00:00', 'Content Modification Time', 'LOG',
         'Log File',
         '[systemd  pid: 1] Listening on ssh.socket - OpenBSD Secure Shell '
         'server socket.',
         'text/syslog', 'GZIP:/var/log/syslog.3.gz', '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
