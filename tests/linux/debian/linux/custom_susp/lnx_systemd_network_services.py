#!/usr/bin/env python3
"""Tests for the lnx_systemd_network_services rule (Linux systemd Network Services Start and Stop)."""

import unittest

from tests import test_lib


class LnxSystemdNetworkServicesRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_systemd_network_services rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_systemd_network_services.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'linux', 'custom_susp', 'lnx_systemd_network_services.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testMatchResolved(self):
    """Tests systemd-resolved (Network Name Resolution)."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_systemd_network_services.yml'])

    # Source: AIT-LDS v2 host fox (dataset/linux/ait-v2-fox.csv).
    rows = [
        ['2022-01-15T06:28:52.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] Stopped Network Name Resolution.',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.5',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testMatchNewFormat(self):
    """Tests the newer "<unit>.service - <Description>" format (not in the dataset)."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_systemd_network_services.yml'])

    # Synthetic row following the systemd >= 247 format of the dataset (e.g. udev, apt-daily).
    rows = [
        ['2025-04-02T17:28:59.000000+00:00', 'Content Modification Time', 'LOG',
         'Log File',
         '[systemd  pid: 1] Started systemd-networkd.service - Network Service.',
         'text/syslog', 'GZIP:/var/log/syslog.4.gz', '-']]

    self.CheckRuleMatches(rule, rows)

  def testNoMatch(self):
    """Tests that other network and time units do not match."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_systemd_network_services.yml'])

    # Source: dataset/linux/full/timeline_full.csv (https://zenodo.org/records/15708611).
    rows = [
        ['2025-04-02T18:01:14.135505+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] Started NetworkManager-dispatcher.service - Network Manager Script Dispatcher Service.',
         'text/syslog',
         'GZIP:/var/log/syslog.4.gz',
         '-'],
        ['2025-04-02T17:01:18.376684+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] Started systemd-timedated.service - Time & Date Service.',
         'text/syslog',
         'GZIP:/var/log/syslog.4.gz',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
