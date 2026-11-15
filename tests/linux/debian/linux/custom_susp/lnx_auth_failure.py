#!/usr/bin/env python3
"""Tests for the lnx_auth_failure rule (Linux Authentication Failure)."""

import unittest

from tests import test_lib


class LnxAuthFailureRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_auth_failure rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_auth_failure.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'linux', 'custom_susp', 'lnx_auth_failure.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
