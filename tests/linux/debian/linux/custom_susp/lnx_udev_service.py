#!/usr/bin/env python3
"""Tests for the lnx_udev_service rule (Linux udev Device Manager Start and Stop)."""

import unittest

from tests import test_lib


class LnxUdevServiceRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_udev_service rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_udev_service.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'linux', 'custom_susp', 'lnx_udev_service.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testNoMatch(self):
    """Tests that other udev lines do not match."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_udev_service.yml'])

    # Source: dataset/linux/full/timeline_full.csv (https://zenodo.org/records/15708611).
    rows = [
        ['2025-04-02T22:04:40.146540+00:00', 'Content Modification Time', 'LOG',
         'Log File',
         '[kernel] systemd[1]: Listening on systemd-udevd-kernel.socket - udev '
         'Kernel Socket.',
         'text/syslog', 'GZIP:/var/log/syslog.4.gz', '-'],
        ['2025-04-02T17:33:46.447100+00:00', 'Content Modification Time', 'LOG',
         'Log File',
         '[systemd  pid: 1] systemd-udevd.service: Deactivated successfully.',
         'text/syslog', 'GZIP:/var/log/syslog.4.gz', '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
