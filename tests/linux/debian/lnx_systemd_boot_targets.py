#!/usr/bin/env python3
"""Tests for the lnx_systemd_boot_targets rule (Linux System Boot Targets and Mounts)."""

import unittest

from tests import test_lib


class LnxSystemdBootTargetsRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_systemd_boot_targets rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_systemd_boot_targets.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'lnx_systemd_boot_targets.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testNoMatch(self):
    """Tests a mounted CD and the socket of SSH."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_systemd_boot_targets.yml'])

    rows = [
        ['2025-05-18T07:15:24.385381+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd  pid: 1] Unmounted media-kenny-Ubuntu\\x2dServer\\x2024.04\\x20LTS\\x20arm64.mount - /media/kenny/Ubuntu-Server 24.04 LTS arm64.',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@299b8f2643544e1aafbac44f20d3f3ab-000000000000428d-000635563ad33d81.journal',
         '-'],
        ['2025-05-18T07:15:24.240850+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd  pid: 1] Closed ssh.socket - OpenBSD Secure Shell server socket.',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@299b8f2643544e1aafbac44f20d3f3ab-000000000000428d-000635563ad33d81.journal',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
