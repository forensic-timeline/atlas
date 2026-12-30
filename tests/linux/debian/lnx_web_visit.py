#!/usr/bin/env python3
"""Tests for the web_visit rule (Web visit to domain)."""

import unittest

from tests import test_lib


class WebVisitRuleTest(test_lib.RuleTestCase):
  """Tests for the web_visit rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_web_visit.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'lnx_web_visit.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testMatchWithoutWww(self):
    """Tests visits to an address without www."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_web_visit.yml'])

    rows = [
        ['2025-04-04T11:45:36.548313+00:00',
         'Last Visited Time',
         'WEBHIST',
         'Firefox History',
         'http://time.is/ [count: 1] Host: time.is visited from:  (URL not typed directly) Transition: TYPED',
         'sqlite/firefox_history',
         'EXT:/home/kenny/snap/firefox/common/.mozilla/firefox/j21zylin.default/places.sqlite',
         '-'],
        ['2025-05-26T02:27:56.754631+00:00',
         'Last Visited Time',
         'WEBHIST',
         'Chrome History',
         'http://google.com/ (Google) [count: 0] Visit from:  Visit count: 1 Type: [TYPED - User typed the URL in the URL bar] (URL not typed directly)',
         'sqlite/chrome_27_history',
         'EXT:/home/kenny/.config/BraveSoftware/Brave-Browser/Default/History',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testNoMatch(self):
    """Tests a web shell command and a cookie of a www. address."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_web_visit.yml'])

    rows = [
        ['2025-05-26T03:26:03.802850+00:00',
         'Last Visited Time',
         'WEBHIST',
         'Firefox History',
         'http://localhost/test-shell.php?cmd=ls [count: 1] Host: localhost visited from:  (URL not typed directly) Transition: TYPED',
         'sqlite/firefox_history',
         'EXT:/home/kenny/snap/firefox/common/.mozilla/firefox/j21zylin.default/places.sqlite',
         '-'],
        ['2025-05-26T02:24:54.184546+00:00',
         'Creation Time',
         'WEBHIST',
         'Firefox Cache',
         'https://www.logitech.com/ (_sfid_fcb3) Flags: [HTTP only]: False',
         'sqlite/firefox_10_cookies',
         'EXT:/home/kenny/snap/firefox/common/.mozilla/firefox/j21zylin.default/cookies.sqlite',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
