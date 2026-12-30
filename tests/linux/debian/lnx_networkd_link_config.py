#!/usr/bin/env python3
"""Tests for the lnx_networkd_link_config rule (Linux Network Interface Configuration)."""

import unittest

from tests import test_lib


class LnxNetworkdLinkConfigRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_networkd_link_config rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_networkd_link_config.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'lnx_networkd_link_config.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testMatchLink(self):
    """Tests the interface configured and IPv6 link-local messages."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_networkd_link_config.yml'])

    # Source: AIT-LDS v2 host fox (dataset/linux/ait-v2-fox.csv).
    rows = [
        ['2022-01-15T06:28:52.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd-networkd  pid: 4690] ens3: Configured',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.5',
         '-'],
        ['2022-01-15T06:28:52.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd-networkd  pid: 4690] ens3: Gained IPv6LL',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.5',
         '-'],
        ['2022-01-15T06:28:52.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd-networkd  pid: 4690] ens3: IPv6 successfully enabled',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.5',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testMatchHostName(self):
    """Tests the host name change by systemd-hostnamed."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_networkd_link_config.yml'])

    # Source: AIT-LDS v2 host fox (dataset/linux/ait-v2-fox.csv).
    rows = [
        ['2022-01-15T06:28:52.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         "[systemd-hostnamed  pid: 4702] Changed host name to 'host-10-35-35-206'",
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.5',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testMatchLinkState(self):
    """Tests a network link that goes down (networkd and the kernel)."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_networkd_link_config.yml'])

    # Source: dataset/linux/full/timeline_full.csv.
    rows = [
        ['2025-04-02T20:07:51.847581+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd-networkd  pid: 837] ens160: Lost carrier',
         'text/syslog',
         'GZIP:/var/log/syslog.4.gz',
         '-'],
        ['2025-05-26T02:30:56.775274+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[kernel] e1000e 0000:02:00.0 ens160: NIC Link is Down',
         'text/syslog',
         'EXT:/var/log/syslog.1',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testNoMatch(self):
    """Tests that an unmanaged link does not match."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_networkd_link_config.yml'])

    # Source: AIT-LDS v2 host fox ("Link is not managed by us", not in upstream systemd v237,
    # so its source is not verified).
    rows = [
        ['2022-01-15T06:28:52.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd-networkd  pid: 4690] lo: Link is not managed by us',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.5',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
