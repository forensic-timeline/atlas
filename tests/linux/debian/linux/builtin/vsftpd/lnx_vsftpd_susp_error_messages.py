#!/usr/bin/env python3
"""Tests for the lnx_vsftpd_susp_error_messages rule (Suspicious VSFTPD Error Messages)."""

import unittest

from tests import test_lib


class LnxVsftpdSuspErrorMessagesRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_vsftpd_susp_error_messages rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'builtin', 'vsftpd', 'lnx_vsftpd_susp_error_messages.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'linux', 'builtin', 'vsftpd', 'lnx_vsftpd_susp_error_messages.csv'])

    self.assertEqual(len(rows), 1)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
