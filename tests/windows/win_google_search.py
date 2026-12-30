#!/usr/bin/env python3
"""Tests for the win_google_search rule (Google search)."""

import unittest

from tests import test_lib


class WinGoogleSearchRuleTest(test_lib.RuleTestCase):
  """Tests for the win_google_search rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['windows', 'win_google_search.yml'])
    rows = self._ReadTestData(['windows', 'win_google_search.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testNoMatch(self):
    """Tests a visit to the Google home page."""
    rule = self._LoadRule(['windows', 'win_google_search.yml'])

    rows = [
        ['2023-12-26 00:45:24.297000+00:00',
         'Last Visited Time',
         'WEBHIST',
         'Firefox History',
         'http://google.com/ [count: 1] Host: google.com visited from:  (URL not typed directly) Transition: TYPED',
         'sqlite/firefox_history',
         'NTFS:\\Users\\User\\AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\my7atezl.default-release\\places.sqlite',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
