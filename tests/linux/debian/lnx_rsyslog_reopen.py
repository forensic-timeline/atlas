#!/usr/bin/env python3
"""Tests for the lnx_rsyslog_reopen rule (Linux rsyslog Log File Reopen)."""

import unittest

from tests import test_lib


class LnxRsyslogReopenRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_rsyslog_reopen rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_rsyslog_reopen.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'lnx_rsyslog_reopen.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testNoMatchStartStop(self):
    """Tests the start and the exit of rsyslogd."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_rsyslog_reopen.yml'])

    rows = [
        ['2025-04-02T18:01:24.811032+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [rsyslogd  pid: 40848] [origin software="rsyslogd" swVersion="8.2312.0" x-pid="40848" x-info="https://www.rsyslog.com"] start',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@0c05ac37dabe4d40abe6a27779439bf1-0000000000000c44-000631ccfad4f969.journal',
         '-'],
        ['2025-04-02T18:01:24.743159+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [rsyslogd  pid: 1138] [origin software="rsyslogd" swVersion="8.2312.0" x-pid="1138" x-info="https://www.rsyslog.com"] exiting on signal 15.',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@0c05ac37dabe4d40abe6a27779439bf1-0000000000000c44-000631ccfad4f969.journal',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
