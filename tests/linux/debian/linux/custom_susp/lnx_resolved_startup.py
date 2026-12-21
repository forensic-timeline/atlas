#!/usr/bin/env python3
"""Tests for the lnx_resolved_startup rule (Linux DNS Resolver Start)."""

import unittest

from tests import test_lib


class LnxResolvedStartupRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_resolved_startup rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_resolved_startup.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'linux', 'custom_susp', 'lnx_resolved_startup.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testMatchNegative(self):
    """Tests the negative trust anchors."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_resolved_startup.yml'])

    # Source: AIT-LDS v2 host fox (dataset/linux/ait-v2-fox.csv).
    rows = [
        ['2022-01-15T06:28:52.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd-resolved  pid: 4700] Negative trust anchors: 10.in-addr.arpa 16.172.in-addr.arpa 17.172.in-addr.arpa 18.172.in-addr.arpa 19.172.in-addr.arpa 20.172.in-addr.arpa 21.172.in-addr.arpa 22.172.in-addr.arpa 23.172.in-addr.arpa 24.172.in-addr.arpa 25.172.in-addr.arpa 26.172.in-addr.arpa 27.172.in-addr.arpa 28.172.in-addr.arpa 29.172.in-addr.arpa 30.172.in-addr.arpa 31.172.in-addr.arpa 168.192.in-addr.arpa d.f.ip6.arpa corp home internal intranet lan local private test',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.5',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testMatchHostname(self):
    """Tests the host name used for local name resolution."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_resolved_startup.yml'])

    # Source: dataset/linux/full/timeline_full.csv (https://zenodo.org/records/15708611).
    rows = [
        ['2025-04-02T17:39:48.802949+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         "[systemd-resolved  pid: 21468] Using system hostname 'kuncen'.",
         'text/syslog',
         'GZIP:/var/log/syslog.4.gz',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testNoMatch(self):
    """Tests that the degraded feature set message does not match."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_resolved_startup.yml'])

    # Source: dataset/linux/full/timeline_full.csv (https://zenodo.org/records/15708611).
    rows = [
        ['2025-04-02T15:09:08.787924+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd-resolved  pid: 641] Using degraded feature set UDP instead of UDP+EDNS0 for DNS server 172.16.168.2.',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@0c05ac37dabe4d40abe6a27779439bf1-0000000000000c44-000631ccfad4f969.journal',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
