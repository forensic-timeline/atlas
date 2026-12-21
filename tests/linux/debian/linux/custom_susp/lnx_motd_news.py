#!/usr/bin/env python3
"""Tests for the lnx_motd_news rule (Linux Message of the Day News)."""

import unittest

from tests import test_lib


class LnxMotdNewsRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_motd_news rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_motd_news.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'linux', 'custom_susp', 'lnx_motd_news.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testNoMatch(self):
    """Tests that a file system entry of the 50-motd-news script does not match."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_motd_news.yml'])

    # Source: dataset/linux/full/timeline_full.csv (https://zenodo.org/records/15708611).
    rows = [
        ['2024-04-22T13:04:27.000000+00:00', 'Content Modification Time', 'FILE',
         'File stat',
         'EXT:/etc/update-motd.d/50-motd-news Type: file Owner identifier: 0 '
         'Group identifier: 0 Mode: 0o755 Number of links: 1',
         'filestat', 'EXT:/etc/update-motd.d/50-motd-news', '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
