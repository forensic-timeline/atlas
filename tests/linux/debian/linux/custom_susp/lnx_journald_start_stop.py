#!/usr/bin/env python3
"""Tests for the lnx_journald_start_stop rule (Linux Journal Service Start and Stop)."""

import unittest

from tests import test_lib


class LnxJournaldStartStopRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_journald_start_stop rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_journald_start_stop.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'linux', 'custom_susp', 'lnx_journald_start_stop.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testMatchSignalReexec(self):
    """Tests journald stopped by systemd when it re-executes itself."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_journald_start_stop.yml'])

    # Source: AIT-LDS v2 host fox (dataset/linux/ait-v2-fox.csv).
    rows = [
        ['2022-01-15T06:28:52.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[kernel] [80980.630301] systemd-journald[399]: Received SIGTERM from PID 1 (systemd).',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.5',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testMatchSignalShutdown(self):
    """Tests journald stopped at shutdown."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_journald_start_stop.yml'])

    # Source: dataset/linux/full/timeline_full.csv (https://zenodo.org/records/15708611).
    rows = [
        ['2025-04-02T19:37:51.250733+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd-journald  pid: 20650] Received SIGTERM from PID 1 (systemd-shutdow).',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@0c05ac37dabe4d40abe6a27779439bf1-0000000000000c44-000631ccfad4f969.journal',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testMatchFlushOld(self):
    """Tests the journal flush service, older format."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_journald_start_stop.yml'])

    # Source: AIT-LDS v2 host fox (dataset/linux/ait-v2-fox.csv).
    rows = [
        ['2022-01-15T06:28:52.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] Started Flush Journal to Persistent Storage.',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.5',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testMatchFlushNew(self):
    """Tests the journal flush service, newer format."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_journald_start_stop.yml'])

    # Source: dataset/linux/full/timeline_full.csv (https://zenodo.org/records/15708611).
    rows = [
        ['2025-04-02T22:04:40.960700+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] Finished systemd-journal-flush.service - Flush Journal to Persistent Storage.',
         'text/syslog',
         'GZIP:/var/log/syslog.4.gz',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testNoMatch(self):
    """Tests that the journald start message does not match."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_journald_start_stop.yml'])

    # Source: dataset/linux/full/timeline_full.csv (https://zenodo.org/records/15708611).
    rows = [
        ['2025-04-02T17:28:59.391890+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd-journald  pid: 20650] Journal started',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@0c05ac37dabe4d40abe6a27779439bf1-0000000000000c44-000631ccfad4f969.journal',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
