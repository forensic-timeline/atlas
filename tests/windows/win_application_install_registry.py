#!/usr/bin/env python3
"""Tests for the win_application_install_registry rule (Windows Application Installed)."""

import unittest

from tests import test_lib


class WinApplicationInstallRegistryRuleTest(test_lib.RuleTestCase):
  """Tests for the win_application_install_registry rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['windows', 'win_application_install_registry.yml'])
    rows = self._ReadTestData(['windows', 'win_application_install_registry.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testNoMatch(self):
    """Tests the Uninstall key itself and an Uninstall key of the application."""
    rule = self._LoadRule(['windows', 'win_application_install_registry.yml'])

    rows = [
        ['2023-12-26 00:43:08.196696+00:00',
         'Content Modification Time',
         'REG',
         'Registry Key',
         '[HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall] (empty)',
         'winreg/winreg_default',
         'NTFS:\\Windows\\System32\\config\\SOFTWARE',
         '-'],
        ['2023-12-26 00:43:06.728392+00:00',
         'Content Modification Time',
         'REG',
         'Registry Key',
         '[HKEY_LOCAL_MACHINE\\Software\\Mozilla\\Mozilla Firefox\\121.0 (x64 en-US)\\Uninstall] Description: [REG_SZ] Mozilla Firefox 121.0 (x64 en-US)',
         'winreg/winreg_default',
         'NTFS:\\Windows\\System32\\config\\SOFTWARE',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
