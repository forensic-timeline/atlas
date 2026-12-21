#!/usr/bin/env python3
"""Tests for the lnx_resolved_full_feature_set rule (Linux DNS Resolver Full Feature Set Resumed)."""

import unittest

from tests import test_lib


class LnxResolvedFullFeatureSetRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_resolved_full_feature_set rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_resolved_full_feature_set.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'linux', 'custom_susp', 'lnx_resolved_full_feature_set.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testNoMatch(self):
    """Tests that the degraded feature set lines do not match."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_resolved_full_feature_set.yml'])

    # Source: AIT-LDS v2 russellmitchell syslog.
    rows = [
        ['2022-01-21T05:55:22.000000+00:00', 'Content Modification Time', 'LOG',
         'Log File',
         '[systemd-resolved  pid: 743] Using degraded feature set (UDP) for DNS '
         'server 10.143.0.1.',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.4', '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
