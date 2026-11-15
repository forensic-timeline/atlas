#!/usr/bin/env python3
"""Tests for the lnx_session_opened rule (Linux Session Opened)."""

import unittest

from tests import test_lib


class LnxSessionOpenedRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_session_opened rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_session_opened.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'linux', 'custom_susp', 'lnx_session_opened.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
