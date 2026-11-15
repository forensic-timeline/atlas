#!/usr/bin/env python3
"""Tests for the google_search rule (Google search)."""

import unittest

from tests import test_lib


class GoogleSearchRuleTest(test_lib.RuleTestCase):
  """Tests for the google_search rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'web', 'google_search.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'web', 'google_search.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
