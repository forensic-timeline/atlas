#!/usr/bin/env python3
"""Tests for the lnx_fstrim rule (Linux Discard Unused Blocks)."""

import unittest

from tests import test_lib


class LnxFstrimRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_fstrim rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_fstrim.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'lnx_fstrim.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testNoMatchTimer(self):
    """Tests the timer of the service."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_fstrim.yml'])

    rows = [
        ['2025-04-02T17:01:16.931206+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd  pid: 1] Started fstrim.timer - Discard unused filesystem blocks once a week.',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@0c05ac37dabe4d40abe6a27779439bf1-0000000000000c44-000631ccfad4f969.journal',
         '-'],
        ['2025-04-02T17:01:16.931040+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd  pid: 1] fstrim.timer: Deactivated successfully.',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@0c05ac37dabe4d40abe6a27779439bf1-0000000000000c44-000631ccfad4f969.journal',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
