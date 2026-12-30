#!/usr/bin/env python3
"""Tests for the win_4672_special_privileges_logon rule (Windows Special Privileges Assigned to New Logon)."""

import unittest

from tests import test_lib


class Win4672SpecialPrivilegesLogonRuleTest(test_lib.RuleTestCase):
  """Tests for the win_4672_special_privileges_logon rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['windows', 'win_4672_special_privileges_logon.yml'])
    rows = self._ReadTestData(['windows', 'win_4672_special_privileges_logon.csv'])

    self.assertEqual(len(rows), 1)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
