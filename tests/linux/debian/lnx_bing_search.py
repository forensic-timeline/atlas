#!/usr/bin/env python3
"""Tests for the bing_search rule (Bing search)."""

import unittest

from tests import test_lib


class BingSearchRuleTest(test_lib.RuleTestCase):
  """Tests for the bing_search rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_bing_search.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'lnx_bing_search.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testNoMatchVisitedFromSearch(self):
    """Tests a page visited from a Bing search."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_bing_search.yml'])

    rows = [
        ['2025-05-26T02:25:53.380253+00:00',
         'Last Visited Time',
         'WEBHIST',
         'Firefox History',
         'https://www.bing.com/ck/a?!&&p=14c96e63eb843ca8734174229ec34745f28707cc865de1022fab636ae155bb0eJmltdHM9MTc0ODEzMTIwMA&ptn=3&ver=2&hsh=4&fclid=30f3ab73-5d15-67ad-1299-beb75c5066de&u=a1aHR0cHM6Ly9oZWltZGFsc2VjdXJpdHkuY29tL2Jsb2cvcHJpdmlsZWdlLWVzY2FsYXRpb24v&ntb=1 [count: 1] Host: www.bing.com visited from: https://www.bing.com/search?q=what+is+privilege+escalation&qs=MT&pq=what+is+privile&sk=MT1&sc=12-15&cvid=5013264B22454BBAB0363116BDA64879&FORM=QBRE&sp=2&ghc=1&lq=0 (www.bing.com) (URL not typed directly) Transition: LINK',
         'sqlite/firefox_history',
         'EXT:/home/kenny/snap/firefox/common/.mozilla/firefox/j21zylin.default/places.sqlite',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
