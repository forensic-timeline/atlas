#!/usr/bin/env python3
"""Tests for the lnx_polkit_service rule (Linux Polkit Service Start and Stop)."""

import unittest

from tests import test_lib


class LnxPolkitServiceRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_polkit_service rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_polkit_service.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'lnx_polkit_service.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testMatchNewerFormats(self):
    """Tests the formats of newer versions."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_polkit_service.yml'])

    rows = [
        ['2025-04-02T17:49:56.506083+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd  pid: 1] Stopping polkit.service - Authorization Manager...',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@0c05ac37dabe4d40abe6a27779439bf1-0000000000000c44-000631ccfad4f969.journal',
         '-'],
        ['2025-04-02T17:49:56.512236+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd  pid: 1] polkit.service: Deactivated successfully.',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@0c05ac37dabe4d40abe6a27779439bf1-0000000000000c44-000631ccfad4f969.journal',
         '-'],
        ['2025-04-02T17:49:56.535006+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [polkitd  pid: 28625] Started polkitd version 124',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@0c05ac37dabe4d40abe6a27779439bf1-0000000000000c44-000631ccfad4f969.journal',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testNoMatchAgent(self):
    """Tests an authentication agent and a pkexec session."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_polkit_service.yml'])

    rows = [
        ['2025-04-02T19:36:44.630490+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [polkitd  pid: 28625] Registered Authentication Agent for unix-session:c1 (system bus name :1.81 [/usr/bin/gnome-shell]  object path /org/freedesktop/PolicyKit1/AuthenticationAgent  locale en_US.UTF-8)',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@0c05ac37dabe4d40abe6a27779439bf1-0000000000000c44-000631ccfad4f969.journal',
         '-'],
        ['2025-05-17T15:41:54.372335+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [pkexec  pid: 60619] pam_unix(polkit-1:session): session opened for user root(uid=0) by kenny(uid=1000)',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/user-1000@299b8f2643544e1aafbac44f20d3f3ab-0000000000004389-000635563c6057b2.journal',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
