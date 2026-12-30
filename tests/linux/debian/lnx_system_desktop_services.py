#!/usr/bin/env python3
"""Tests for the lnx_system_desktop_services rule (Linux System and Desktop Service Start and Stop)."""

import unittest

from tests import test_lib


class LnxSystemDesktopServicesRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_system_desktop_services rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_system_desktop_services.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'lnx_system_desktop_services.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testNoMatch(self):
    """Tests services that matter for security."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_system_desktop_services.yml'])

    rows = [
        ['2025-05-26T02:32:33.208710+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd  pid: 1] Stopping firewalld.service - firewalld - dynamic firewall daemon...',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@bc63a2483d2143a6ab069393f95a122d-00000000000091fd-00063600a571a0c4.journal',
         '-'],
        ['2025-05-26T02:32:29.827150+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd  pid: 1] Stopping vsftpd.service - vsftpd FTP server...',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@bc63a2483d2143a6ab069393f95a122d-00000000000091fd-00063600a571a0c4.journal',
         '-'],
        ['2025-05-26T02:32:29.818973+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd  pid: 1] Stopping rsyslog.service - System Logging Service...',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@bc63a2483d2143a6ab069393f95a122d-00000000000091fd-00063600a571a0c4.journal',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
