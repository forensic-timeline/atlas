#!/usr/bin/env python3
"""Tests for the lnx_grub_boot_success rule (Linux GRUB Successful Boot Record)."""

import unittest

from tests import test_lib


class LnxGrubBootSuccessRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_grub_boot_success rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_grub_boot_success.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'lnx_grub_boot_success.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testMatchOther(self):
    """Tests the init script and the end of the service."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_grub_boot_success.yml'])

    rows = [
        ['2022-01-15T06:29:17.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[grub-common  pid: 6030] * Recording successful boot for GRUB',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.5',
         '-'],
        ['2022-01-15T06:29:17.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[grub-common  pid: 6030] ...done.',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.5',
         '-'],
        ['2025-04-02T22:04:39.908496+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd  pid: 1] grub-common.service: Deactivated successfully.',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@0c05ac37dabe4d40abe6a27779439bf1-00000000000004fe-000631d2d6c4c4fc.journal',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testNoMatchFallback(self):
    """Tests the GRUB failed boot detection."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_grub_boot_success.yml'])

    rows = [
        ['2025-04-02T22:04:39.911415+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd  pid: 1] Starting grub-initrd-fallback.service - GRUB failed boot detection...',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@0c05ac37dabe4d40abe6a27779439bf1-00000000000004fe-000631d2d6c4c4fc.journal',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
