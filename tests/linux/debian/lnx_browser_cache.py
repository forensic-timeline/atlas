#!/usr/bin/env python3
"""Tests for the lnx_browser_cache rule (Browser Cache)."""

import unittest

from tests import test_lib


class LnxBrowserCacheRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_browser_cache rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_browser_cache.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'lnx_browser_cache.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testNoMatch(self):
    """Tests a visit in the browser history and a Firefox cookie (source Firefox Cache)."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_browser_cache.yml'])

    rows = [
        ['2025-04-04T11:45:36.548313+00:00',
         'Last Visited Time',
         'WEBHIST',
         'Firefox History',
         'http://time.is/ [count: 1] Host: time.is visited from:  (URL not typed directly) Transition: TYPED',
         'sqlite/firefox_history',
         'EXT:/home/kenny/snap/firefox/common/.mozilla/firefox/j21zylin.default/places.sqlite',
         '-'],
        ['2025-04-04T11:45:38.683944+00:00',
         'Creation Time',
         'WEBHIST',
         'Firefox Cache',
         'https://time.is/ (analytics) Flags: [HTTP only]: False',
         'sqlite/firefox_10_cookies',
         'EXT:/home/kenny/snap/firefox/common/.mozilla/firefox/j21zylin.default/cookies.sqlite',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
