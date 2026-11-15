#!/usr/bin/env python3
"""Tests for the lnx_user_mod rule (Linux User Modification Activity)."""

import unittest

from tests import test_lib


class LnxUserModRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_user_mod rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_user_mod.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'linux', 'custom_susp', 'lnx_user_mod.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
