#!/usr/bin/env python3
"""Tests for the youtube_watch rule (Youtube watch)."""

import unittest

from tests import test_lib


class YoutubeWatchRuleTest(test_lib.RuleTestCase):
  """Tests for the youtube_watch rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'web', 'youtube_watch.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'web', 'youtube_watch.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testNoMatch(self):
    """Tests that a page visited from a /watch URL does not match."""
    rule = self._LoadRule(['linux', 'debian', 'web', 'youtube_watch.yml'])

    # Source: dataset/linux/full/timeline_full.csv
    # (https://zenodo.org/records/15708611): the visited URL is the YouTube
    # home page; /watch only appears in the "visited from" part.
    rows = [
        ['2025-05-26T02:39:00.505294+00:00', 'Last Visited Time', 'WEBHIST',
         'Firefox History',
         'https://www.youtube.com/ (YouTube) [count: 3] Host: www.youtube.com '
         'visited from: https://www.youtube.com/watch?v=12cVbJRWxZ0 '
         '(www.youtube.com) (URL not typed directly) Transition: LINK',
         'sqlite/firefox_history',
         'EXT:/home/kenny/snap/firefox/common/.mozilla/firefox/j21zylin.default/'
         'places.sqlite',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
