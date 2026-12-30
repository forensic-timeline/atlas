#!/usr/bin/env python3
"""Tests for the win_5058_key_file_operation rule (Windows Key File Operation)."""

import unittest

from tests import test_lib


class Win5058KeyFileOperationRuleTest(test_lib.RuleTestCase):
  """Tests for the win_5058_key_file_operation rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['windows', 'win_5058_key_file_operation.yml'])
    rows = self._ReadTestData(['windows', 'win_5058_key_file_operation.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
