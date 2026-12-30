#!/usr/bin/env python3
"""Tests for the lnx_postfix_mail_processing rule (Linux Postfix Mail Processing)."""

import unittest

from tests import test_lib


class LnxPostfixMailProcessingRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_postfix_mail_processing rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_postfix_mail_processing.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'lnx_postfix_mail_processing.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testMatchOtherSteps(self):
    """Tests the other steps of a mail."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_postfix_mail_processing.yml'])

    rows = [
        ['2025-04-29T05:28:01.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[postfix/pickup] [932538]: 27C72249E4C: uid=1010 from=<dtelk3000>',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-'],
        ['2025-04-29T05:28:01.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[postfix/cleanup] [933661]: 27C72249E4C: message-id=<20250429052801.27C72249E4C@localhost>',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-'],
        ['2025-04-29T05:28:01.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[postfix/qmgr] [130602]: 27C72249E4C: removed',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-'],
        ['2025-04-29T05:28:01.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[postfix/bounce] [930720]: 27C72249E4C: sender non-delivery notification: 2C576249E4F',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-'],
        ['2025-04-29T06:09:46.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[postfix/smtp] [955904]: 4D777249E5A: to=<root@server-2.localdomain>  relay=none  delay=0.04  delays=0/0/0.04/0  dsn=5.4.4  status=bounced (Host or domain name not found. Name service error for name=server-2.localdomain type=AAAA: Host not found)',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testNoMatchConnections(self):
    """Tests a connection, a failed login and an unreachable server."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_postfix_mail_processing.yml'])

    rows = [
        ['2025-04-29T05:31:51.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[postfix/smtpd] [942717]: connect from unknown[193.169.128.9]',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-'],
        ['2025-04-29T05:33:40.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[postfix/smtpd] [943139]: warning: unknown[179.130.51.35]: SASL LOGIN authentication failed: Invalid authentication mechanism',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-'],
        ['2025-04-29T05:32:50.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[postfix/smtp] [942953]: connect to ASPMX.L.GOOGLE.COM[2404:6800:4003:c1a::1b]:25: Network is unreachable',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
