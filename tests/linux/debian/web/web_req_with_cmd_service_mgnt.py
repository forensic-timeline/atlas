#!/usr/bin/env python3
"""Tests for the web_req_with_cmd_service_mgnt rule (Service Management Commands in HTTP Request)."""

import unittest

from tests import test_lib


class WebReqWithCmdServiceMgntRuleTest(test_lib.RuleTestCase):
  """Tests for the web_req_with_cmd_service_mgnt rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    # Synthetic test data: the artifact is not in the datasets; the row follows the
    # Plaso format of real rows of the same parser.
    rule = self._LoadRule(['linux', 'debian', 'web', 'web_req_with_cmd_service_mgnt.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'web', 'web_req_with_cmd_service_mgnt.csv'])

    # The command is base64 in the query string: decode it like sigmadft -d
    # before matching.
    rows = test_lib.DecodeRows(rows)

    self.assertEqual(len(rows), 1)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
