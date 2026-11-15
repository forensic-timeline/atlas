#!/usr/bin/env python3
"""Tests for the lnx_cron_crontab_file_modification rule (Modifying Crontab)."""

import unittest

from tests import test_lib


class LnxCronCrontabFileModificationRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_cron_crontab_file_modification rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'builtin', 'cron', 'lnx_cron_crontab_file_modification.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'linux', 'builtin', 'cron', 'lnx_cron_crontab_file_modification.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
