#!/usr/bin/env python3
"""Tests for the lnx_anacron_job rule (Linux Anacron Job)."""

import unittest

from tests import test_lib


class LnxAnacronJobRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_anacron_job rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_anacron_job.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'lnx_anacron_job.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testMatchOther(self):
    """Tests the other lines of anacron."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_anacron_job.yml'])

    rows = [
        ['2025-10-01T07:30:01.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[anacron  pid: 21830] Anacron 2.3 started on 2025-10-01',
         'text/syslog_traditional',
         'GZIP:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.7.gz',
         '-'],
        ['2025-10-01T07:30:01.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         "[anacron  pid: 21830] Will run job `cron.daily' in 5 min.",
         'text/syslog_traditional',
         'GZIP:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.7.gz',
         '-'],
        ['2025-09-30T07:40:01.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         "[anacron  pid: 16193] Updated timestamp for job `cron.weekly' to 2025-09-30",
         'text/syslog_traditional',
         'GZIP:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.7.gz',
         '-'],
        ['2025-09-30T07:40:02.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         "[anacron  pid: 15931] Job `cron.weekly' terminated",
         'text/syslog_traditional',
         'GZIP:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.7.gz',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testNoMatchOtherJob(self):
    """Tests changed copies: another job and a job that failed."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_anacron_job.yml'])

    rows = [
        ['2025-10-01T07:35:01.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         "[anacron  pid: 21830] Job `update.sh' started",
         'text/syslog_traditional',
         'GZIP:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.7.gz',
         '-'],
        ['2025-09-30T07:35:02.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         "[anacron  pid: 15931] Job `cron.daily' terminated (exit status: 1)",
         'text/syslog_traditional',
         'GZIP:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.7.gz',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
