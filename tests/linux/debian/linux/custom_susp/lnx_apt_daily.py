#!/usr/bin/env python3
"""Tests for the lnx_apt_daily rule (Linux Daily APT Activity)."""

import unittest

from tests import test_lib


class LnxAptDailyRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_apt_daily rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_apt_daily.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'linux', 'custom_susp', 'lnx_apt_daily.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testNoMatch(self):
    """Tests that the apt-daily timer lines do not match."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_apt_daily.yml'])

    # Source: dataset/linux/full/timeline_full.csv (https://zenodo.org/records/15708611).
    rows = [
        ['2025-04-02T22:04:40.994900+00:00', 'Content Modification Time', 'LOG',
         'Log File',
         '[systemd  pid: 1] Started apt-daily-upgrade.timer - Daily apt upgrade '
         'and clean activities.',
         'text/syslog', 'GZIP:/var/log/syslog.4.gz', '-'],
        ['2025-04-02T19:37:47.948555+00:00', 'Content Modification Time', 'LOG',
         'Log File',
         '[systemd  pid: 1] Stopped apt-daily.timer - Daily apt download '
         'activities.',
         'text/syslog', 'GZIP:/var/log/syslog.4.gz', '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
