#!/usr/bin/env python3
"""Tests for the win_browser_cache rule (Browser Cache)."""

import unittest

from tests import test_lib


class WinBrowserCacheRuleTest(test_lib.RuleTestCase):
  """Tests for the win_browser_cache rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['windows', 'win_browser_cache.yml'])
    rows = self._ReadTestData(['windows', 'win_browser_cache.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testNoMatch(self):
    """Tests a visit in the browser history and a Firefox cookie (source Firefox Cache)."""
    rule = self._LoadRule(['windows', 'win_browser_cache.yml'])

    rows = [
        ['2023-12-26 00:45:24.297000+00:00',
         'Last Visited Time',
         'WEBHIST',
         'Firefox History',
         'http://google.com/ [count: 1] Host: google.com visited from:  (URL not typed directly) Transition: TYPED',
         'sqlite/firefox_history',
         'NTFS:\\Users\\User\\AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\my7atezl.default-release\\places.sqlite',
         '-'],
        ['2023-12-26 00:46:17.220000+00:00',
         'Creation Time',
         'WEBHIST',
         'Firefox Cache',
         'http://www.w3schools.com/ (_pbjs_userid_consent_data) Flags: [HTTP only]: False',
         'sqlite/firefox_10_cookies',
         'NTFS:\\Users\\User\\AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\my7atezl.default-release\\cookies.sqlite',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
