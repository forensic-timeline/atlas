#!/usr/bin/env python3
"""Tests for the web_rfi_param_inject rule (Remote File Inclusion - Parameter Injection)."""

import unittest

from tests import test_lib


class WebRfiParamInjectRuleTest(test_lib.RuleTestCase):
  """Tests for the web_rfi_param_inject rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    # Synthetic test data: the artifact is not in the datasets; the row follows the
    # Plaso format of real rows of the same parser.
    rule = self._LoadRule(['linux', 'debian', 'web', 'web_rfi_param_inject.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'web', 'web_rfi_param_inject.csv'])

    self.assertEqual(len(rows), 1)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
