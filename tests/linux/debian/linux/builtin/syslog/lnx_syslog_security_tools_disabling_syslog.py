#!/usr/bin/env python3
"""Tests for the lnx_syslog_security_tools_disabling_syslog rule (Disabling Security Tools - Builtin)."""

import unittest

from tests import test_lib


class LnxSyslogSecurityToolsDisablingSyslogRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_syslog_security_tools_disabling_syslog rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'builtin', 'syslog', 'lnx_syslog_security_tools_disabling_syslog.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'linux', 'builtin', 'syslog', 'lnx_syslog_security_tools_disabling_syslog.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
