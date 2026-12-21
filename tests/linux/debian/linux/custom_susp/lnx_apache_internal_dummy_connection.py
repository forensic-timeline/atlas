#!/usr/bin/env python3
"""Tests for the lnx_apache_internal_dummy_connection rule (Linux Apache Internal Dummy Connection)."""

import unittest

from tests import test_lib


class LnxApacheInternalDummyConnectionRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_apache_internal_dummy_connection rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_apache_internal_dummy_connection.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'linux', 'custom_susp', 'lnx_apache_internal_dummy_connection.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testMatchWithoutOpenSsl(self):
    """Tests a server description without OpenSSL (Apache 2.4.52)."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_apache_internal_dummy_connection.yml'])

    # Source: dataset/linux/sim-1.csv.
    rows = [
        ['2026-08-22T13:30:03.000000+07:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: OPTIONS * HTTP/1.0 from: ::1 code: 200 user_agent: Apache/2.4.52 (Ubuntu) (internal dummy connection)',
         'text/apache_access',
         'OS:evidences\\\\apache2\\\\access.log',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testNoMatch(self):
    """Tests that other OPTIONS requests and a forged dummy connection from another address do not match."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_apache_internal_dummy_connection.yml'])

    # Source: AIT-LDS v2 host harrison (dataset/linux/ait-v2-harrison.csv), and a synthetic
    # row: the dummy connection user agent sent from a remote address.
    rows = [
        ['2022-02-04T09:22:44.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: OPTIONS /index.php?rest_route=%2Fwp%2Fv2%2Fpages&_locale=user HTTP/1.1 from: 10.237.1.238 code: 200 referer: https://intranet.mannsmith.harrison.com/wp-admin/post-new.php user_agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML  like Gecko) HeadlessChrome/97.0.4692.71 Safari/537.36',
         'text/apache_access',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\intranet.mannsmith.harrison.com-access.log.5',
         '-'],
        ['2022-01-15T06:20:26.000000+00:00', 'Recorded Time', 'LOG',
         'Apache Access Log',
         'http_request: OPTIONS * HTTP/1.0 from: 10.35.33.116 code: 200 '
         'user_agent: Apache/2.4.29 (Ubuntu) OpenSSL/1.1.1 (internal dummy '
         'connection)',
         'text/apache_access', 'OS:/var/log/apache2/access.log', '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
