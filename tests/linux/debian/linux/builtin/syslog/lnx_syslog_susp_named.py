#!/usr/bin/env python3
"""Tests for the lnx_syslog_susp_named rule (Suspicious Named Error)."""

import unittest

from tests import test_lib


class LnxSyslogSuspNamedRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_syslog_susp_named rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'builtin', 'syslog', 'lnx_syslog_susp_named.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'linux', 'builtin', 'syslog', 'lnx_syslog_susp_named.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
