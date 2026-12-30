#!/usr/bin/env python3
"""Tests for the lnx_postfix_config_warning rule (Linux Postfix Configuration Warning)."""

import unittest

from tests import test_lib


class LnxPostfixConfigWarningRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_postfix_config_warning rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_postfix_config_warning.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'lnx_postfix_config_warning.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testMatchOther(self):
    """Tests the script of the package and the other compatibility lines."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_postfix_config_warning.yml'])

    rows = [
        ['2025-04-29T06:09:11.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[configure-instance.sh] [952210]: postconf: warning: /etc/postfix/main.cf: unused parameter: virtual_create_maildirsize=yes',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-'],
        ['2025-04-29T06:09:11.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[postfix] [952199]: See http://www.postfix.org/COMPATIBILITY_README.html for details',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-'],
        ['2025-04-29T06:09:11.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[postfix] [952199]: To disable backwards compatibility use "postconf compatibility_level=3.6" and "postfix reload"',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-'],
        ['2025-04-29T06:09:44.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[postfix/trivial-rewrite] [955901]: using backwards-compatible default setting append_dot_mydomain=yes to rewrite "server-2" to "server-2.localdomain"',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testNoMatchOtherWarnings(self):
    """Tests other Postfix warnings."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_postfix_config_warning.yml'])

    rows = [
        ['2025-04-29T05:31:51.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[postfix/smtpd] [942717]: warning: cannot get RSA certificate from file "/etc/pki/dovecot/certs/dovecot.pem": disabling TLS support',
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
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
