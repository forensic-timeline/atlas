#!/usr/bin/env python3
"""Tests for the lnx_cron_job_run rule (Linux Cron Job Run)."""

import unittest

from tests import test_lib


class LnxCronJobRunRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_cron_job_run rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_cron_job_run.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'linux', 'custom_susp', 'lnx_cron_job_run.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testNoMatch(self):
    """Tests that a cron PAM session line does not match."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_cron_job_run.yml'])

    # Source: AIT-LDS v2 russellmitchell auth.log: the PAM session that cron
    # opens for the same job is covered by lnx_cron_session, not this rule.
    rows = [
        ['2022-01-21T00:09:01.000000+00:00', 'Content Modification Time', 'LOG',
         'Log File',
         '[CRON  pid: 10125] pam_unix(cron:session): session closed for user root',
         'text/syslog_traditional',
         'OS:D:\0experiment\1-1-plaso-sec\data\evidences\auth.log.1', '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
