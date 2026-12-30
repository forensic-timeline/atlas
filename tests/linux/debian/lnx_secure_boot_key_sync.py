#!/usr/bin/env python3
"""Tests for the lnx_secure_boot_key_sync rule (Linux Secure Boot Key Sync)."""

import unittest

from tests import test_lib


class LnxSecureBootKeySyncRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_secure_boot_key_sync rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_secure_boot_key_sync.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'lnx_secure_boot_key_sync.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
