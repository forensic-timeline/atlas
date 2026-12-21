#!/usr/bin/env python3
"""Tests for the lnx_timesyncd_sync rule (Linux Time Synchronization)."""

import unittest

from tests import test_lib


class LnxTimesyncdSyncRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_timesyncd_sync rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_timesyncd_sync.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'linux', 'custom_susp', 'lnx_timesyncd_sync.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testMatchNetworkChanged(self):
    """Tests the new attempt after the network configuration changed."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_timesyncd_sync.yml'])

    # Source: dataset/linux/full/timeline_full.csv (https://zenodo.org/records/15708611).
    rows = [
        ['2025-04-02T17:55:15.290426+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd-timesyncd  pid: 20971] Network configuration changed  trying to establish connection.',
         'text/syslog',
         'GZIP:/var/log/syslog.4.gz',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testNoMatch(self):
    """Tests that failed synchronization attempts do not match."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_timesyncd_sync.yml'])

    # Source: dataset/linux/full/timeline_full.csv (https://zenodo.org/records/15708611).
    rows = [
        ['2025-05-22T22:41:49.392862+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd-timesyncd  pid: 880] Timed out waiting for reply from 185.125.190.57:123 (ntp.ubuntu.com).',
         'text/syslog',
         'EXT:/var/log/syslog.1',
         '-'],
        ['2025-05-18T01:19:57.584035+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd-timesyncd  pid: 81877] No network connectivity  watching for changes.',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@299b8f2643544e1aafbac44f20d3f3ab-000000000000428d-000635563ad33d81.journal',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
