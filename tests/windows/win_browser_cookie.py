#!/usr/bin/env python3
"""Tests for the win_browser_cookie rule (Browser Cookie)."""

import unittest

from tests import test_lib


class WinBrowserCookieRuleTest(test_lib.RuleTestCase):
  """Tests for the win_browser_cookie rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['windows', 'win_browser_cookie.yml'])
    rows = self._ReadTestData(['windows', 'win_browser_cookie.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testNoMatch(self):
    """Tests a visit in the browser history and a cached file."""
    rule = self._LoadRule(['windows', 'win_browser_cookie.yml'])

    rows = [
        ['2023-12-26 00:45:24.297000+00:00',
         'Last Visited Time',
         'WEBHIST',
         'Firefox History',
         'http://google.com/ [count: 1] Host: google.com visited from:  (URL not typed directly) Transition: TYPED',
         'sqlite/firefox_history',
         'NTFS:\\Users\\User\\AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\my7atezl.default-release\\places.sqlite',
         '-'],
        ['2023-12-26 00:34:33.459996+00:00',
         'Creation Time',
         'WEBHIST',
         'Chrome Cache',
         'Original URL: https://www.bing.com/bloomfilterfiles/ExpandedDomainsFilterGlobal.json',
         'chrome_cache',
         'NTFS:\\Users\\User\\AppData\\Local\\Microsoft\\Edge\\User Data\\Default\\Cache\\Cache_Data\\index',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
