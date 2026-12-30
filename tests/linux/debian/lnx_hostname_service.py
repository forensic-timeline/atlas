#!/usr/bin/env python3
"""Tests for the lnx_hostname_service rule (Linux Hostname Service Start and Stop)."""

import unittest

from tests import test_lib


class LnxHostnameServiceRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_hostname_service rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_hostname_service.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'lnx_hostname_service.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testMatchDeactivated(self):
    """Tests the end of the service."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_hostname_service.yml'])

    rows = [
        ['2025-04-02T18:01:44.161015+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd  pid: 1] systemd-hostnamed.service: Deactivated successfully.',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@0c05ac37dabe4d40abe6a27779439bf1-0000000000000c44-000631ccfad4f969.journal',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testNoMatchChanged(self):
    """Tests a changed host name."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_hostname_service.yml'])

    rows = [
        ['2022-01-15T06:28:52.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         "[systemd-hostnamed  pid: 4702] Changed host name to 'host-10-35-35-206'",
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.5',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
