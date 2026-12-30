#!/usr/bin/env python3
"""Tests for the win_appx_package_registered rule (Windows App Package Registered)."""

import unittest

from tests import test_lib


class WinAppxPackageRegisteredRuleTest(test_lib.RuleTestCase):
  """Tests for the win_appx_package_registered rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['windows', 'win_appx_package_registered.yml'])
    rows = self._ReadTestData(['windows', 'win_appx_package_registered.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testNoMatch(self):
    """Tests the same event with a Remove operation (synthetic, the test data row with operation 2)."""
    rule = self._LoadRule(['windows', 'win_appx_package_registered.yml'])

    rows = [
        ['2023-12-26 00:34:29.153263+00:00',
         'Content Modification Time',
         'EVT',
         'WinEVTX',
         "[400 / 0x0190] Provider identifier: {3f471139-acb7-4a01-b7a7-ff5da4ba2d43} Source Name: Microsoft-Windows-AppXDeployment-Server Strings: ['2'  'Microsoft.AsyncTextService_10.0.22621.1_neutral__8wekyb3d8bbwe'  ' (AppxManifest.xml) '  'C:'  '0x00000000'  'true'  '\\\\\\\\?\\\\Volume{003304ef-4aef-4f53-b084-1d0010452165}'  'false'  '0x00000001'  'false'  '0x0004000004040240'  'false'  'false'  'false'  'NULL'  'svchost.exe AppReadiness'  'false'  '0x00000408'  '0x00000800'  'false'  'false'  ''  ''  'ms-resource:AppDisplayName'] Computer Name: WinDev2311Eval Record Number: 8451 Event Level: 4",
         'winevtx',
         'NTFS:\\Windows\\System32\\winevt\\Logs\\Microsoft-Windows-AppXDeploymentServer%4Operational.evtx',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
