#!/usr/bin/env python3
"""Tests for the lnx_systemd_reload rule (Linux systemd Configuration Reload)."""

import unittest

from tests import test_lib


class LnxSystemdReloadRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_systemd_reload rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_systemd_reload.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'lnx_systemd_reload.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testMatchOtherLines(self):
    """Tests the rsyslog summary and the other lines of the newer systemd."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_systemd_reload.yml'])

    # Source: AIT-LDS v2 host russellmitchell and the 2025 Linux dataset.
    rows = [
        ['2022-01-21T06:31:16.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] message repeated 4 times: [ Reloading.]',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.4',
         '-'],
        ['2025-04-02T17:01:16.798544+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd  pid: 1] Reloading...',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@0c05ac37dabe4d40abe6a27779439bf1-0000000000000c44-000631ccfad4f969.journal',
         '-'],
        ['2025-04-02T17:01:16.899876+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd  pid: 1] Reloading finished in 101 ms.',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@0c05ac37dabe4d40abe6a27779439bf1-0000000000000c44-000631ccfad4f969.journal',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testNoMatch(self):
    """Tests the reload of a single service and of the polkit rules."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_systemd_reload.yml'])

    # Source: AIT-LDS v2 host russellmitchell and the 2025 Linux dataset.
    rows = [
        ['2022-01-22T06:25:02.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] Reloading The Apache HTTP Server.',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.4',
         '-'],
        ['2025-04-02T17:36:47.259157+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd  pid: 1] Reloading dbus.service - D-Bus System Message Bus...',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@0c05ac37dabe4d40abe6a27779439bf1-0000000000000c44-000631ccfad4f969.journal',
         '-'],
        ['2025-04-02T17:01:17.476900+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [polkitd  pid: 1034] Reloading rules',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@0c05ac37dabe4d40abe6a27779439bf1-0000000000000c44-000631ccfad4f969.journal',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
