#!/usr/bin/env python3
"""Tests for the web_req_with_cmd_file_read rule (File Read Commands in HTTP Request)."""

import unittest

from tests import test_lib


class WebReqWithCmdFileReadRuleTest(test_lib.RuleTestCase):
  """Tests for the web_req_with_cmd_file_read rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    # Source:
    #   dataset/linux/sample-for-sigma-rule.csv id 15
    #   dataset/linux/sample-for-sigma-rule.csv id 23
    rule = self._LoadRule(['linux', 'debian', 'web', 'web_req_with_cmd_file_read.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'web', 'web_req_with_cmd_file_read.csv'])

    # The command is base64 in the query string: decode it like sigmadft -d
    # before matching.
    rows = test_lib.DecodeRows(rows)

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
