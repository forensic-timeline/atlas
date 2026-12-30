#!/usr/bin/env python3
"""Tests for the lnx_tmpfiles_clean rule (Linux Cleanup of Temporary Directories)."""

import unittest

from tests import test_lib


class LnxTmpfilesCleanRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_tmpfiles_clean rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_tmpfiles_clean.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'lnx_tmpfiles_clean.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testMatchOtherLines(self):
    """Tests the end line of the older systemd and the start line of the newer one."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_tmpfiles_clean.yml'])

    # Source: AIT-LDS v2 host russellmitchell and the 2025 Linux dataset.
    rows = [
        ['2022-01-21T11:28:52.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] Started Cleanup of Temporary Directories.',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.4',
         '-'],
        ['2025-04-02T15:19:40.128832+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd  pid: 1] Starting systemd-tmpfiles-clean.service - Cleanup of Temporary Directories...',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@0c05ac37dabe4d40abe6a27779439bf1-0000000000000c44-000631ccfad4f969.journal',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testNoMatch(self):
    """Tests the timer and the deactivation line of the service."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_tmpfiles_clean.yml'])

    # Source: the 2025 Linux dataset.
    rows = [
        ['2024-02-27T17:26:04.000000+00:00',
         'Content Modification Time',
         'FILE',
         'File stat',
         'EXT:/usr/lib/systemd/system/systemd-tmpfiles-clean.timer Type: file Owner identifier: 0 Group identifier: 0 Mode: 0o644 Number of links: 1',
         'filestat',
         'EXT:/usr/lib/systemd/system/systemd-tmpfiles-clean.timer',
         '-'],
        ['2025-04-02T15:19:40.149316+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd  pid: 1] systemd-tmpfiles-clean.service: Deactivated successfully.',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@0c05ac37dabe4d40abe6a27779439bf1-0000000000000c44-000631ccfad4f969.journal',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
