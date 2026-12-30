#!/usr/bin/env python3
"""Tests for the lnx_update_notifier_download rule (Linux Update Notifier Download)."""

import unittest

from tests import test_lib


class LnxUpdateNotifierDownloadRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_update_notifier_download rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_update_notifier_download.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'lnx_update_notifier_download.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testMatchDeactivated(self):
    """Tests the end of the service."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_update_notifier_download.yml'])

    rows = [
        ['2026-08-22T13:33:46.000000+07:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] update-notifier-download.service: Deactivated successfully.',
         'text/syslog_traditional',
         'OS:evidences\\\\syslog',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testNoMatchTimer(self):
    """Tests the timer of the service."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_update_notifier_download.yml'])

    rows = [
        ['2025-04-02T19:39:57.763272+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd  pid: 1] Started update-notifier-download.timer - Download data for packages that failed at package install time.',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@299b8f2643544e1aafbac44f20d3f3ab-0000000000002205-000631d0ca8ba447.journal',
         '-'],
        ['2025-04-02T19:37:47.952003+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd  pid: 1] update-notifier-download.timer: Deactivated successfully.',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@0c05ac37dabe4d40abe6a27779439bf1-0000000000000c44-000631ccfad4f969.journal',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
