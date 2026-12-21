#!/usr/bin/env python3
"""Tests for the lnx_systemd_manager_start rule (Linux systemd Manager Start)."""

import unittest

from tests import test_lib


class LnxSystemdManagerStartRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_systemd_manager_start rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_systemd_manager_start.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'linux', 'custom_susp', 'lnx_systemd_manager_start.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testMatchKernel(self):
    """Tests the detected virtualization and the kernel ratelimit line."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_systemd_manager_start.yml'])

    # Source: AIT-LDS v2 host fox (dataset/linux/ait-v2-fox.csv).
    rows = [
        ['2022-01-15T06:28:51.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[kernel] [80979.990289] systemd[1]: Detected virtualization kvm.',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.5',
         '-'],
        ['2022-01-15T06:28:51.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[kernel] [80979.977326] systemd: 36 output lines suppressed due to ratelimiting',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.5',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testNoMatch(self):
    """Tests that a systemd configuration reload does not match."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_systemd_manager_start.yml'])

    # Source: AIT-LDS v2 host fox (dataset/linux/ait-v2-fox.csv).
    rows = [
        ['2022-01-15T06:27:33.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] Reloading.',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.5',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
