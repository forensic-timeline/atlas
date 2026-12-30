#!/usr/bin/env python3
"""Tests for the lnx_os_prober rule (Linux OS Prober Scan)."""

import unittest

from tests import test_lib


class LnxOsProberRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_os_prober rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_os_prober.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'lnx_os_prober.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testMatchOtherLines(self):
    """Tests the other os-prober line and the results of other scripts."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_os_prober.yml'])

    # Source: AIT-LDS v2 host russellmitchell.
    rows = [
        ['2022-01-21T06:32:28.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[os-prober] debug: os detected by /usr/lib/os-probes/50mounted-tests',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.4',
         '-'],
        ['2022-01-21T06:32:28.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[05efi] debug: Not on UEFI platform',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.4',
         '-'],
        ['2022-01-21T06:32:28.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[50mounted-tests] debug: /dev/vda14 type not recognised; skipping',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.4',
         '-'],
        ['2022-01-21T06:32:28.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[macosx-prober] debug: /dev/vda15 is not an HFS+ partition: exiting',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.4',
         '-'],
        ['2022-01-21T06:32:28.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[83haiku] debug: /dev/vda15 is not a BeFS partition: exiting',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.4',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testNoMatch(self):
    """Tests the files and the package of os-prober and the debug line of another program."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_os_prober.yml'])

    # Source: the 2025 Linux dataset; the last row is synthetic.
    rows = [
        ['2023-03-07T13:24:16.000000+00:00',
         'Content Modification Time',
         'FILE',
         'File stat',
         'EXT:/usr/bin/os-prober Type: file Owner identifier: 0 Group identifier: 0 Mode: 0o755 Number of links: 1',
         'filestat',
         'EXT:/usr/bin/os-prober',
         '-'],
        ['2025-04-02T12:19:01.000000+00:00',
         'Added Time',
         'LOG',
         'dpkg log file',
         'status installed os-prober:arm64 1.81ubuntu4',
         'text/dpkg',
         'EXT:/var/log/dpkg.log.1',
         '-'],
        ['2023-03-07T13:24:16.000000+00:00',
         'Content Modification Time',
         'FILE',
         'File stat',
         'EXT:/usr/lib/os-probes/mounted/20microsoft Type: file Owner identifier: 0 Group identifier: 0 Mode: 0o755 Number of links: 1',
         'filestat',
         'EXT:/usr/lib/os-probes/mounted/20microsoft',
         '-'],
        ['2022-01-21T06:32:28.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[myapp] debug: running /usr/local/bin/check on /dev/vda1',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.4',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
