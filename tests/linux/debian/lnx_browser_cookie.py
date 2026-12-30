#!/usr/bin/env python3
"""Tests for the lnx_browser_cookie rule (Browser Cookie)."""

import unittest

from tests import test_lib


class LnxBrowserCookieRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_browser_cookie rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_browser_cookie.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'lnx_browser_cookie.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testNoMatch(self):
    """Tests a visit in the browser history and a cache entry."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_browser_cookie.yml'])

    rows = [
        ['2025-04-04T11:45:36.548313+00:00',
         'Last Visited Time',
         'WEBHIST',
         'Firefox History',
         'http://time.is/ [count: 1] Host: time.is visited from:  (URL not typed directly) Transition: TYPED',
         'sqlite/firefox_history',
         'EXT:/home/kenny/snap/firefox/common/.mozilla/firefox/j21zylin.default/places.sqlite',
         '-'],
        ['2025-05-26T02:28:32.935852+00:00',
         'Creation Time',
         'WEBHIST',
         'Chrome Cache',
         'Original URL: Chrome/136.0.7103.113-Google Inc. (Google)-ANGLE (Google  Vulkan 1.3.0 (SwiftShader Device (LLVM 10.0.0) (0x0000C0DE))  SwiftShader driver-5.0.0)-5.0.0-Google-A',
         'chrome_cache',
         'EXT:/home/kenny/.config/BraveSoftware/Brave-Browser/Default/GPUCache/index',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
