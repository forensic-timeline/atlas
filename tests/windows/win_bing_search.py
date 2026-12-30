#!/usr/bin/env python3
"""Tests for the win_bing_search rule (Bing search)."""

import unittest

from tests import test_lib


class WinBingSearchRuleTest(test_lib.RuleTestCase):
  """Tests for the win_bing_search rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['windows', 'win_bing_search.yml'])
    rows = self._ReadTestData(['windows', 'win_bing_search.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testNoMatch(self):
    """Tests a visit to the Bing home page."""
    rule = self._LoadRule(['windows', 'win_bing_search.yml'])

    rows = [
        ['2023-12-26 00:35:38.837851+00:00',
         'Last Visited Time',
         'WEBHIST',
         'Chrome History',
         'https://bing.com/ (Bing) [count: 1] Visit from: http://bing.com/ (Bing) Visit count: 1 Type: [TYPED - User typed the URL in the URL bar] (URL typed 1 time)',
         'sqlite/chrome_27_history',
         'NTFS:\\Users\\User\\AppData\\Local\\Microsoft\\Edge\\User Data\\Default\\History',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
