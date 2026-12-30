#!/usr/bin/env python3
"""Tests for the win_browser_file_download rule (Browser File Download)."""

import unittest

from tests import test_lib


class WinBrowserFileDownloadRuleTest(test_lib.RuleTestCase):
  """Tests for the win_browser_file_download rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['windows', 'win_browser_file_download.yml'])
    rows = self._ReadTestData(['windows', 'win_browser_file_download.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
