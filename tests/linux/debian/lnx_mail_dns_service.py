#!/usr/bin/env python3
"""Tests for the lnx_mail_dns_service rule (Linux Mail and DNS Service Start and Stop)."""

import unittest

from tests import test_lib


class LnxMailDnsServiceRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_mail_dns_service rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_mail_dns_service.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'lnx_mail_dns_service.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testMatchOther(self):
    """Tests the other programs."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_mail_dns_service.yml'])

    rows = [
        ['2025-04-29T06:09:08.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] Stopped PowerDNS Authoritative Server.',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-'],
        ['2025-04-29T06:09:11.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] Started OpenDKIM Milter.',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-'],
        ['2025-04-29T06:10:33.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] Stopping Dovecot IMAP/POP3 email server...',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-'],
        ['2025-04-29T06:09:11.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] postfix@-.service: Deactivated successfully.',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-'],
        ['2025-04-29T06:09:12.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[postfix/postfix-script] [952453]: starting the Postfix mail system',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-'],
        ['2025-04-29T06:09:11.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[postfix/master] [130600]: terminating on signal 15',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-'],
        ['2025-04-29T06:10:34.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[dovecot] master: Dovecot v2.3.16 (7e2e900c1a) starting up for imap  pop3 (core dumps disabled)',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-'],
        ['2025-04-29T06:10:33.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[dovecot] master: Warning: Killed with signal 15 (by pid=959895 uid=0 code=kill)',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-'],
        ['2025-04-29T06:09:11.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[opendkim] [952191]: OpenDKIM Filter v2.11.0 starting',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-'],
        ['2025-04-29T06:09:08.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[pdns_server] [952112]: UDP server bound to 155.155.155.155:53',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testNoMatchOther(self):
    """Tests connections, a Dovecot error, a changed library and a changed copy killed by a user."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_mail_dns_service.yml'])

    rows = [
        ['2025-04-29T05:31:51.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[postfix/smtpd] [942717]: connect from unknown[193.169.128.9]',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-'],
        ['2025-04-29T05:56:08.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[dovecot] imap-login: Disconnected: Too many invalid commands (no auth attempts in 0 secs): user=<>  rip=71.179.62.159  lip=255.255.255.87  session=<fmn5dOQzKoJnLfYX>',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-'],
        ['2025-04-29T06:53:42.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[dovecot] imap-login: Error: Diffie-Hellman key exchange requested  but no DH parameters provided. Set ssl_dh=</path/to/dh.pem',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-'],
        ['2025-04-29T06:09:12.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[postfix/postfix-script] [952433]: warning: /var/spool/postfix/lib/x86_64-linux-gnu/libnss_dns.so.2 and /lib/x86_64-linux-gnu/libnss_dns.so.2 differ',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-'],
        ['2025-04-29T06:10:33.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[dovecot] master: Warning: Killed with signal 15 (by pid=959895 uid=1000 code=kill)',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
