#!/usr/bin/env python3
"""Tests for the lnx_package_installation rule (Linux Package Installation)."""

import unittest

from tests import test_lib


class LnxPackageInstallationRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_package_installation rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_package_installation.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'lnx_package_installation.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testNoMatch(self):
    """Tests a removed package."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_package_installation.yml'])

    # not in the dataset, written after the format of the log
    rows = [
        ['2025-05-26T02:26:44.000000+00:00',
         'Added Time',
         'LOG',
         'dpkg log file',
         'remove netcat-openbsd:arm64 1.226-1ubuntu2 <none>',
         'text/dpkg',
         'EXT:/var/log/dpkg.log.1',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
