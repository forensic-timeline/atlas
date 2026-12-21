#!/usr/bin/env python3
"""Tests for the lnx_dbus_config_reload rule (Linux D-Bus Configuration Reload)."""

import unittest

from tests import test_lib


class LnxDbusConfigReloadRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_dbus_config_reload rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_dbus_config_reload.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'linux', 'custom_susp', 'lnx_dbus_config_reload.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testMatchSession(self):
    """Tests a reload of a session bus."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_dbus_config_reload.yml'])

    # Source: dataset/linux/full/timeline_full.csv (https://zenodo.org/records/15708611).
    rows = [
        ['2025-05-18T01:16:14.698774+00:00', 'Content Modification Time', 'LOG',
         'Log File',
         '[dbus-daemon  pid: 1996] [session uid=1000 pid=1996] Reloaded '
         'configuration',
         'text/syslog', 'EXT:/var/log/syslog.1', '-']]

    self.CheckRuleMatches(rule, rows)

  def testNoMatch(self):
    """Tests that other dbus-daemon configuration lines do not match."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_dbus_config_reload.yml'])

    # Source: dataset/linux/full/timeline_full.csv (https://zenodo.org/records/15708611).
    rows = [
        ['2025-04-02T17:12:27.911332+00:00', 'Content Modification Time', 'LOG',
         'Log File',
         '[dbus-daemon  pid: 1019] Unknown username "geoclue" in message bus '
         'configuration file',
         'text/syslog', 'GZIP:/var/log/syslog.4.gz', '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
