#!/usr/bin/env python3
"""Tests for the lnx_openlitespeed_service rule (Linux OpenLiteSpeed Service Start and Stop)."""

import unittest

from tests import test_lib


class LnxOpenlitespeedServiceRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_openlitespeed_service rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_openlitespeed_service.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'lnx_openlitespeed_service.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testMatchOther(self):
    """Tests the stop, its script and the running processes."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_openlitespeed_service.yml'])

    rows = [
        ['2025-04-29T06:09:13.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] Stopped OpenLiteSpeed HTTP Server.',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-'],
        ['2025-04-29T06:09:13.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] lshttpd.service: Deactivated successfully.',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-'],
        ['2025-04-29T06:09:13.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] lshttpd.service: Unit process 1082 (lsphp) remains running after unit stopped.',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-'],
        ['2025-04-29T06:09:13.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[lswsctrl] [952503]: [OK] litespeed: graceful stop.',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-'],
        ['2025-04-29T06:09:13.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[lswsctrl] [952514]: [OK] Send SIGUSR1 to 296553',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testNoMatchOtherProcess(self):
    """Tests a changed copy with another process, and another service."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_openlitespeed_service.yml'])

    rows = [
        ['2025-04-29T06:09:13.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] lshttpd.service: Found left-over process 1082 (xmrig) in control group while starting unit. Ignoring.',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-'],
        ['2025-04-29T06:06:29.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] lscpd.service: Found left-over process 130789 (lscpd) in control group while starting unit. Ignoring.',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
