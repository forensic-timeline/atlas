#!/usr/bin/env python3
"""Tests for the win_5061_cryptographic_operation rule (Windows Cryptographic Operation)."""

import unittest

from tests import test_lib


class Win5061CryptographicOperationRuleTest(test_lib.RuleTestCase):
  """Tests for the win_5061_cryptographic_operation rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['windows', 'win_5061_cryptographic_operation.yml'])
    rows = self._ReadTestData(['windows', 'win_5061_cryptographic_operation.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
