#!/usr/bin/env python3
"""Tests for the lnx_php_session_clean rule (Linux PHP Session Cleanup)."""

import unittest

from tests import test_lib


class LnxPhpSessionCleanRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_php_session_clean rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_php_session_clean.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'linux', 'custom_susp', 'lnx_php_session_clean.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testNoMatch(self):
    """Tests that the "Finished" line of the unit does not match."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_php_session_clean.yml'])

    # Source: dataset/linux/activities (https://zenodo.org/records/15708611).
    rows = [
        ['2025-05-26T03:09:00.282352+00:00', 'Content Modification Time', 'LOG',
         'Log File',
         '[systemd  pid: 1] Finished phpsessionclean.service - Clean php '
         'session files.',
         'text/syslog', 'EXT:/var/log/syslog.1', '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
