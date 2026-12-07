#!/usr/bin/env python3
"""Tests for the lnx_cron_session rule (Linux Cron Job Session)."""

import unittest

from tests import test_lib


class LnxCronSessionRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_cron_session rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_cron_session.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'linux', 'custom_susp', 'lnx_cron_session.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testNoMatch(self):
    """Tests that sessions of other services and cron job runs do not match."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_cron_session.yml'])

    # Source: dataset/linux/activities (https://zenodo.org/records/15708611)
    # and the AIT-LDS v2 russellmitchell syslog: a sudo session and a
    # "Cron ran:" job line are not cron PAM sessions.
    rows = [
        ['2025-05-26T02:26:36.556741+00:00', 'Content Modification Time', 'LOG',
         'Log File',
         '[sudo] pam_unix(sudo:session): session opened for user root(uid=0) '
         'by kenny(uid=1000)',
         'text/syslog', 'EXT:/var/log/auth.log.1', '-'],
        ['2022-01-21T23:17:01.000000+00:00', 'Content Modification Time', 'LOG',
         'Cron log',
         'Cron ran: cd / && run-parts --report /etc/cron.hourly for user: root '
         'pid: 16717',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.4', '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
