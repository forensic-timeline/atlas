#!/usr/bin/env python3
"""Tests for the lnx_apache_service rule (Linux Apache Service Start, Stop and Reload)."""

import unittest

from tests import test_lib


class LnxApacheServiceRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_apache_service rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_apache_service.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'lnx_apache_service.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testMatchOther(self):
    """Tests the stop, the init script and the apachectl message."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_apache_service.yml'])

    rows = [
        ['2025-04-12T12:17:04.670754+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] Stopping apache2.service - The Apache HTTP Server...',
         'text/syslog',
         'GZIP:/var/log/syslog.3.gz',
         '-'],
        ['2025-04-12T12:17:04.700255+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] apache2.service: Deactivated successfully.',
         'text/syslog',
         'GZIP:/var/log/syslog.3.gz',
         '-'],
        ['2025-10-01T07:35:01.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[apache2  pid: 21972] Reloading web server: apache2.',
         'text/syslog_traditional',
         'GZIP:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.7.gz',
         '-'],
        ['2026-08-22T13:29:44.000000+07:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         "[apachectl  pid: 1630] AH00558: apache2: Could not reliably determine the server\\'s fully qualified domain name  using 127.0.1.1. Set the ServerName directive globally to suppress this message",
         'text/syslog_traditional',
         'OS:evidences\\\\syslog',
         '-'],
        ['2025-04-12T12:17:03.427655+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         "[apachectl  pid: 31302] AH00558: apache2: Could not reliably determine the server's fully qualified domain name  using 127.0.1.1. Set the 'ServerName' directive globally to suppress this message",
         'text/syslog',
         'GZIP:/var/log/syslog.3.gz',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testNoMatch(self):
    """Tests a killed Apache process, another Apache unit and the logrotate warning."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_apache_service.yml'])

    rows = [
        ['2025-05-17T15:26:26.337923+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd  pid: 1] apache2.service: Killing process 31936 (apache2) with signal SIGKILL.',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@299b8f2643544e1aafbac44f20d3f3ab-000000000000428d-000635563ad33d81.journal',
         '-'],
        ['2025-04-12T12:17:03.691281+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] Starting apache-htcacheclean.service - Disk Cache Cleaning Daemon for Apache HTTP Server...',
         'text/syslog',
         'GZIP:/var/log/syslog.3.gz',
         '-'],
        ['2025-05-19T00:05:54.685310+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         "kuncen [apache2.logrotate  pid: 9300] Warning: The unit file  source configuration file or drop-ins of apache2.service changed on disk. Run 'systemctl daemon-reload' to reload units.",
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@f41f2c11b33f46ce87ee5c5593c97ddb-0000000000005df1-00063564e7817983.journal',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
