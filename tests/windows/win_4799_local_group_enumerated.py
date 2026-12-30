#!/usr/bin/env python3
"""Tests for the win_4799_local_group_enumerated rule (Windows Local Group Membership Enumerated)."""

import unittest

from tests import test_lib


class Win4799LocalGroupEnumeratedRuleTest(test_lib.RuleTestCase):
  """Tests for the win_4799_local_group_enumerated rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['windows', 'win_4799_local_group_enumerated.yml'])
    rows = self._ReadTestData(['windows', 'win_4799_local_group_enumerated.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
