#!/usr/bin/env python3
"""Tests for the lnx_network_connection rule (Linux Network Connection Activity)."""

import unittest

from tests import test_lib


class LnxNetworkConnectionRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_network_connection rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_network_connection.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'lnx_network_connection.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testNoMatch(self):
    """Tests warnings and audit lines of NetworkManager."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_network_connection.yml'])

    rows = [
        ['2025-05-26T02:31:06.350996+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [NetworkManager  pid: 1195] <warn>  [1748226664.9261] firewalld: [b4eb0dd697d0ca16 remove:"ens160"]: complete: request failed (Timeout was reached)',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@bc63a2483d2143a6ab069393f95a122d-00000000000091fd-00063600a571a0c4.journal',
         '-'],
        ['2025-05-26T02:30:47.341920+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [NetworkManager  pid: 1195] <info>  [1748226646.9797] audit: op="sleep-control" arg="on" pid=6704 uid=0 result="success"',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@bc63a2483d2143a6ab069393f95a122d-00000000000091fd-00063600a571a0c4.journal',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
