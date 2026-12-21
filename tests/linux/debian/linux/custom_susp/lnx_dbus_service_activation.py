#!/usr/bin/env python3
"""Tests for the lnx_dbus_service_activation rule (Linux D-Bus Service Activation)."""

import unittest

from tests import test_lib


class LnxDbusServiceActivationRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_dbus_service_activation rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_dbus_service_activation.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'linux', 'custom_susp', 'lnx_dbus_service_activation.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testMatchDirect(self):
    """Tests an activation without systemd on a session bus."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_dbus_service_activation.yml'])

    # Source: dataset/linux/full/timeline_full.csv (https://zenodo.org/records/15708611).
    rows = [
        ['2025-04-02T19:36:53.151860+00:00', 'Content Modification Time', 'LOG',
         'Systemd journal',
         'kuncen [dbus-daemon  pid: 41511] [session uid=1000 pid=41511] '
         'Activating service name=\'org.gnome.Shell.Screencast\' requested by '
         '\':1.23\' (uid=1000 pid=41645 comm="/usr/bin/gnome-shell" '
         'label="unconfined")',
         'systemd_journal',
         ('EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/user-1000@'
          '0c05ac37dabe4d40abe6a27779439bf1-0000000000000c56-000631ccff94cf3f.journal'), '-']]

    self.CheckRuleMatches(rule, rows)

  def testNoMatch(self):
    """Tests that failed activations do not match."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_dbus_service_activation.yml'])

    # Source: dataset/linux/full/timeline_full.csv (https://zenodo.org/records/15708611).
    rows = [
        ['2025-04-12T04:03:24.929188+00:00', 'Content Modification Time', 'LOG',
         'Log File',
         '[dbus-daemon  pid: 1040] [system] Failed to activate service '
         '\'org.bluez\': timed out (service_start_timeout=25000ms)',
         'text/syslog', 'GZIP:/var/log/auth.log.3.gz', '-'],
        ['2025-04-02T19:37:48.161602+00:00', 'Content Modification Time', 'LOG',
         'Systemd journal',
         'kuncen [dbus-daemon  pid: 1019] [system] Activation via systemd failed '
         'for unit \'polkit.service\': Transaction for polkit.service/start is '
         'destructive (systemd-binfmt.service has \'stop\' job queued  but '
         '\'start\' is included in transaction).',
         'systemd_journal',
         ('EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@'
          '0c05ac37dabe4d40abe6a27779439bf1-0000000000000c44-000631ccfad4f969.journal'), '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
