#!/usr/bin/env python3
"""Tests for the lnx_php_session_clean rule (Linux PHP Session Cleanup)."""

import unittest

from tests import test_lib


class LnxPhpSessionCleanRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_php_session_clean rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_php_session_clean.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'lnx_php_session_clean.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testMatchNewerSystemd(self):
    """Tests the "<unit> - <description>" format of newer systemd."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_php_session_clean.yml'])

    # Source: dataset/linux/activities (https://zenodo.org/records/15708611).
    rows = [
        ['2025-05-26T03:09:00.282352+00:00', 'Content Modification Time', 'LOG',
         'Log File',
         '[systemd  pid: 1] Finished phpsessionclean.service - Clean php '
         'session files.',
         'text/syslog', 'EXT:/var/log/syslog.1', '-']]

    self.CheckRuleMatches(rule, rows)

  def testMatchFinished(self):
    """Tests the end of the service."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_php_session_clean.yml'])

    rows = [
        ['2025-04-29T05:39:00.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] Finished Clean php session files.',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-'],
        ['2025-04-29T05:39:00.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] phpsessionclean.service: Deactivated successfully.',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testNoMatchTimer(self):
    """Tests a changed copy with the timer of the service."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_php_session_clean.yml'])

    rows = [
        ['2025-04-29T05:39:00.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] phpsessionclean.timer: Deactivated successfully.',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
