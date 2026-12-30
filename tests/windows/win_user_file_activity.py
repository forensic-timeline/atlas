#!/usr/bin/env python3
"""Tests for the win_user_file_activity rule (Windows User File Activity)."""

import unittest

from tests import test_lib


class WinUserFileActivityRuleTest(test_lib.RuleTestCase):
  """Tests for the win_user_file_activity rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['windows', 'win_user_file_activity.yml'])
    rows = self._ReadTestData(['windows', 'win_user_file_activity.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testNoMatch(self):
    """Tests a user folder itself, a desktop.ini file and a file in AppData."""
    rule = self._LoadRule(['windows', 'win_user_file_activity.yml'])

    rows = [
        ['2023-12-26 00:39:15.392026+00:00',
         'Last Access Time',
         'FILE',
         'File stat',
         'NTFS:\\Users\\User\\Downloads Type: directory',
         'filestat',
         'NTFS:\\Users\\User\\Downloads',
         '-'],
        ['2023-12-26 00:39:18.644040+00:00',
         'Last Access Time',
         'FILE',
         'File stat',
         'NTFS:\\Users\\Public\\Documents\\desktop.ini Type: file',
         'filestat',
         'NTFS:\\Users\\Public\\Documents\\desktop.ini',
         '-'],
        ['2023-12-26 00:34:26.537094+00:00',
         'Creation Time',
         'FILE',
         'File stat',
         'NTFS:\\Users\\User\\AppData\\Local\\Packages\\Microsoft.AsyncTextService_8wekyb3d8bbwe\\Settings\\settings.dat Type: file',
         'filestat',
         'NTFS:\\Users\\User\\AppData\\Local\\Packages\\Microsoft.AsyncTextService_8wekyb3d8bbwe\\Settings\\settings.dat',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
