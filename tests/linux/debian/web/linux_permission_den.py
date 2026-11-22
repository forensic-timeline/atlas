#!/usr/bin/env python3
"""Tests for the linux_permission_den rule (Systemd Permission Denied Event)."""

import unittest

from tests import test_lib


class LinuxPermissionDenRuleTest(test_lib.RuleTestCase):
  """Tests for the linux_permission_den rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    # Source:
    #   dataset/linux/full/timeline_full.csv id 700851 (https://zenodo.org/records/15708611)
    #   dataset/linux/full/timeline_full.csv id 791276 (https://zenodo.org/records/15708611)
    rule = self._LoadRule(['linux', 'debian', 'web', 'linux_permission_den.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'web', 'linux_permission_den.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
