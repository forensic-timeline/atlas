#!/usr/bin/env python3
"""Tests for the lnx_motd_service rule (Linux Message of the Day Update)."""

import unittest

from tests import test_lib


class LnxMotdServiceRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_motd_service rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_motd_service.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'linux', 'custom_susp', 'lnx_motd_service.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testNoMatch(self):
    """Tests that the motd-news timer lines do not match."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_motd_service.yml'])

    # Source: dataset/linux/full/timeline_full.csv (https://zenodo.org/records/15708611).
    rows = [
        ['2025-05-26T02:32:43.285388+00:00', 'Content Modification Time', 'LOG',
         'Log File',
         '[systemd  pid: 1] Started motd-news.timer - Message of the Day.',
         'text/syslog', 'EXT:/var/log/syslog', '-'],
        ['2025-05-18T01:16:07.134314+00:00', 'Content Modification Time', 'LOG',
         'Log File',
         '[systemd  pid: 1] Stopping motd-news.timer - Message of the Day...',
         'text/syslog', 'EXT:/var/log/syslog.1', '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
