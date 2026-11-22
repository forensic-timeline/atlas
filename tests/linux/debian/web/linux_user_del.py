#!/usr/bin/env python3
"""Tests for the linux_user_del rule (User Deletion Activity)."""

import unittest

from tests import test_lib


class LinuxUserDelRuleTest(test_lib.RuleTestCase):
  """Tests for the linux_user_del rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    # Synthetic test data: the artifact is not in the datasets; the row follows the
    # Plaso format of real rows of the same parser.
    rule = self._LoadRule(['linux', 'debian', 'web', 'linux_user_del.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'web', 'linux_user_del.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
