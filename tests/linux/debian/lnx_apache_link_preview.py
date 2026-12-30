#!/usr/bin/env python3
"""Tests for the lnx_apache_link_preview rule (Linux Apache Link Preview)."""

import unittest

from tests import test_lib


class LnxApacheLinkPreviewRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_apache_link_preview rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_apache_link_preview.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'lnx_apache_link_preview.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testNoMatchAttack(self):
    """Tests changed copies: a 404, POST, web shell, SQL injection and another tool after the name."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_apache_link_preview.yml'])

    rows = [
        ['2025-09-23T04:56:45.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET /28.php?mkJur=anon50dbb1156baf&mkID=anon905bb18c5f58&mkSem=1&mkThn=2025&mkKelas=kelasapa&mkThnKurikulum=2023 HTTP/1.0 from: 255.102.154.224 code: 404 user_agent: WhatsApp/226.159.135.110',
         'text/apache_access',
         'GZIP:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\web-access.log.14.gz',
         '-'],
        ['2025-09-23T04:56:45.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: POST /28.php?mkJur=anon50dbb1156baf&mkID=anon905bb18c5f58&mkSem=1&mkThn=2025&mkKelas=kelasapa&mkThnKurikulum=2023 HTTP/1.0 from: 255.102.154.224 code: 200 user_agent: WhatsApp/226.159.135.110',
         'text/apache_access',
         'GZIP:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\web-access.log.14.gz',
         '-'],
        ['2025-09-23T04:56:45.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET /wp-content/uploads/2022/01/a.php?x=28.php?mkJur=anon50dbb1156baf&mkID=anon905bb18c5f58&mkSem=1&mkThn=2025&mkKelas=kelasapa&mkThnKurikulum=2023 HTTP/1.0 from: 255.102.154.224 code: 200 user_agent: WhatsApp/226.159.135.110',
         'text/apache_access',
         'GZIP:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\web-access.log.14.gz',
         '-'],
        ['2025-09-23T04:56:45.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET /?id=1+union+select+1&x=28.php?mkJur=anon50dbb1156baf&mkID=anon905bb18c5f58&mkSem=1&mkThn=2025&mkKelas=kelasapa&mkThnKurikulum=2023 HTTP/1.0 from: 255.102.154.224 code: 200 user_agent: WhatsApp/226.159.135.110',
         'text/apache_access',
         'GZIP:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\web-access.log.14.gz',
         '-'],
        ['2025-09-23T04:56:45.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET /28.php?mkJur=anon50dbb1156baf&mkID=anon905bb18c5f58&mkSem=1&mkThn=2025&mkKelas=kelasapa&mkThnKurikulum=2023 HTTP/1.0 from: 255.102.154.224 code: 200 user_agent: sqlmap WhatsApp/226.159.135.110',
         'text/apache_access',
         'GZIP:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\web-access.log.14.gz',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
