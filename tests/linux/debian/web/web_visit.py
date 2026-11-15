#!/usr/bin/env python3
"""Tests for the web_visit rule (Web visit to domain)."""

import unittest

from tests import test_lib


class WebVisitRuleTest(test_lib.RuleTestCase):
  """Tests for the web_visit rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'web', 'web_visit.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'web', 'web_visit.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
