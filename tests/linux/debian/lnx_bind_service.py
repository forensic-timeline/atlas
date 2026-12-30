#!/usr/bin/env python3
"""Tests for the lnx_bind_service rule (Linux BIND DNS Server Start and Stop)."""

import unittest

from tests import test_lib


class LnxBindServiceRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_bind_service rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_bind_service.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'lnx_bind_service.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testNoMatch(self):
    """Tests errors of the configuration and of the service."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_bind_service.yml'])

    rows = [
        ['2025-05-26T02:43:24.808681+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         "kuncen [named  pid: 8825] /etc/bind/named.conf.options:26: 'options' redefined near 'options'",
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system.journal',
         '-'],
        ['2025-05-26T02:34:43.287951+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd  pid: 1] systemd-networkd-wait-online.service: Main process exited  code=exited  status=1/FAILURE',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@13d7e024a35342ed904ef23fe341e064-00000000000097cf-00063600c31d064a.journal',
         '-'],
        ['2025-05-26T02:32:44.289675+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [named  pid: 1560] zone faulty.example.com/IN: not loaded due to errors.',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@13d7e024a35342ed904ef23fe341e064-00000000000097cf-00063600c31d064a.journal',
         '-'],
        ['2025-05-26T02:43:24.808738+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [named  pid: 8825] exiting (due to fatal error)',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system.journal',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
