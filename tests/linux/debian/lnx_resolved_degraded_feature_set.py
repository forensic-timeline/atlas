#!/usr/bin/env python3
"""Tests for the lnx_resolved_degraded_feature_set rule (Linux DNS Resolver Degraded Feature Set)."""

import unittest

from tests import test_lib


class LnxResolvedDegradedFeatureSetRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_resolved_degraded_feature_set rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_resolved_degraded_feature_set.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'lnx_resolved_degraded_feature_set.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testNoMatchFull(self):
    """Tests the return to the full feature set."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_resolved_degraded_feature_set.yml'])

    rows = [
        ['2022-01-25T05:20:14.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd-resolved  pid: 691] Grace period over  resuming full feature set (UDP+EDNS0) for DNS server 192.168.188.1.',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.6',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
