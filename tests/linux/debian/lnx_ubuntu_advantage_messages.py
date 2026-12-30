#!/usr/bin/env python3
"""Tests for the lnx_ubuntu_advantage_messages rule (Linux Ubuntu Advantage Messages Update)."""

import unittest

from tests import test_lib


class LnxUbuntuAdvantageMessagesRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_ubuntu_advantage_messages rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_ubuntu_advantage_messages.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'lnx_ubuntu_advantage_messages.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testNoMatchOtherUnits(self):
    """Tests other Ubuntu Advantage units."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_ubuntu_advantage_messages.yml'])

    rows = [
        ['2025-04-02T19:39:57.795534+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd  pid: 1] ubuntu-advantage.service - Ubuntu Pro Background Auto Attach was skipped because no trigger condition checks were met.',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@299b8f2643544e1aafbac44f20d3f3ab-0000000000002205-000631d0ca8ba447.journal',
         '-'],
        ['2025-04-02T19:36:54.915004+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd  pid: 1] Started ubuntu-advantage-desktop-daemon.service - Desktop service for Ubuntu Advantage.',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@0c05ac37dabe4d40abe6a27779439bf1-0000000000000c44-000631ccfad4f969.journal',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
