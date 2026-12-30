#!/usr/bin/env python3
"""Tests for the win_5379_credential_manager_read rule (Windows Credential Manager Credentials Read)."""

import unittest

from tests import test_lib


class Win5379CredentialManagerReadRuleTest(test_lib.RuleTestCase):
  """Tests for the win_5379_credential_manager_read rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['windows', 'win_5379_credential_manager_read.yml'])
    rows = self._ReadTestData(['windows', 'win_5379_credential_manager_read.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
