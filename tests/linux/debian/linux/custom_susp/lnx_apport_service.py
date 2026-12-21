#!/usr/bin/env python3
"""Tests for the lnx_apport_service rule (Linux Apport Service Start and Stop)."""

import unittest

from tests import test_lib


class LnxApportServiceRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_apport_service rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_apport_service.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'linux', 'custom_susp', 'lnx_apport_service.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testMatchLsb(self):
    """Tests the lines of the unit systemd makes for the init script (LSB: ...)."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_apport_service.yml'])

    # Source: AIT-LDS v2 fox syslog.
    syslog = 'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.5'
    rows = [
        ['2022-01-15T06:27:34.000000+00:00', 'Content Modification Time', 'LOG',
         'Log File',
         '[systemd  pid: 1] Stopped LSB: automatic crash report generation.',
         'text/syslog_traditional', syslog, '-'],
        ['2022-01-15T06:27:37.000000+00:00', 'Content Modification Time', 'LOG',
         'Log File',
         '[systemd  pid: 1] Starting LSB: automatic crash report generation...',
         'text/syslog_traditional', syslog, '-']]

    self.CheckRuleMatches(rule, rows)

  def testNoMatch(self):
    """Tests that other apport unit lines of systemd do not match."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_apport_service.yml'])

    # Source: dataset/linux/full/timeline_full.csv (https://zenodo.org/records/15708611).
    journal = ('EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@'
               '0c05ac37dabe4d40abe6a27779439bf1-0000000000000c44-'
               '000631ccfad4f969.journal')
    rows = [
        ['2025-04-02T17:58:05.672250+00:00', 'Content Modification Time', 'LOG',
         'Systemd journal',
         'kuncen [systemd  pid: 1] apport.service: Deactivated successfully.',
         'systemd_journal', journal, '-'],
        ['2025-04-02T17:59:05.769545+00:00', 'Content Modification Time', 'LOG',
         'Systemd journal',
         'kuncen [systemd  pid: 1] apport-forward.socket - Unix socket for '
         'apport crash forwarding was skipped because of an unmet condition '
         'check (ConditionVirtualization=container).',
         'systemd_journal', journal, '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
