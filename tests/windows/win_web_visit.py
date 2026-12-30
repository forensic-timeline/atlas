#!/usr/bin/env python3
"""Tests for the win_web_visit rule (Web visit to domain)."""

import unittest

from tests import test_lib


class WinWebVisitRuleTest(test_lib.RuleTestCase):
  """Tests for the win_web_visit rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['windows', 'win_web_visit.yml'])
    rows = self._ReadTestData(['windows', 'win_web_visit.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testMatchWithoutWww(self):
    """Tests a visit in Firefox to an address without www."""
    rule = self._LoadRule(['windows', 'win_web_visit.yml'])

    rows = [
        ['2023-12-26 00:45:24.297000+00:00',
         'Last Visited Time',
         'WEBHIST',
         'Firefox History',
         'http://google.com/ [count: 1] Host: google.com visited from:  (URL not typed directly) Transition: TYPED',
         'sqlite/firefox_history',
         'NTFS:\\Users\\User\\AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\my7atezl.default-release\\places.sqlite',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testNoMatch(self):
    """Tests a file download, a cookie and a cached file."""
    rule = self._LoadRule(['windows', 'win_web_visit.yml'])

    rows = [
        ['2023-12-26 00:37:07.505660+00:00',
         'Start Time',
         'WEBHIST',
         'Chrome History',
         'https://cdn.stubdownloader.services.mozilla.com/builds/firefox-stub/en-US/win/ef5a2910edab879b9d22df3dbd331af666fa69b040641e1e053b2ea6ca113d26/Firefox%20Installer.exe (C:\\Users\\User\\Downloads\\Firefox Installer.exe). State: Complete. Received 349976 of 349976 bytes. Interrupt Reason: No Interrupt - Success. Danger Type: Content May Be Malicious - (eg: extension is exe but Safe Browsing has not finished checking the content).',
         'sqlite/chrome_27_history',
         'NTFS:\\Users\\User\\AppData\\Local\\Microsoft\\Edge\\User Data\\Default\\History',
         '-'],
        ['2023-12-26 00:46:17.220000+00:00',
         'Creation Time',
         'WEBHIST',
         'Firefox Cache',
         'http://www.w3schools.com/ (_pbjs_userid_consent_data) Flags: [HTTP only]: False',
         'sqlite/firefox_10_cookies',
         'NTFS:\\Users\\User\\AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\my7atezl.default-release\\cookies.sqlite',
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
