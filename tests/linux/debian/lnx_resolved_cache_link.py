#!/usr/bin/env python3
"""Tests for the lnx_resolved_cache_link rule (Linux DNS Resolver Cache and Link Update)."""

import unittest

from tests import test_lib


class LnxResolvedCacheLinkRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_resolved_cache_link rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_resolved_cache_link.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'lnx_resolved_cache_link.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
