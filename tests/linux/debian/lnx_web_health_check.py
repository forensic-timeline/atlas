#!/usr/bin/env python3
"""Tests for the lnx_web_health_check rule (Linux Web Health Check)."""

import unittest

from tests import test_lib


class LnxWebHealthCheckRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_web_health_check rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_web_health_check.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'lnx_web_health_check.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testNoMatchOtherRequests(self):
    """Tests changed copies: a PHP file, parameters, a 404 and text after the user agent."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_web_health_check.yml'])

    rows = [
        ['2025-04-29T05:28:00.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET /shell.php HTTP/2 from: 71.237.203.193 code: 200 user_agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML  like Gecko) Chrome/92.155.155.155 Safari/537.36 SafeLine-CE/v8-4-0',
         'text/apache_access',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\home\\sub1.domain1.com\\logs\\sub1.domain1.com.access_log',
         '-'],
        ['2025-04-29T05:28:00.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET /?cmd=id HTTP/2 from: 71.237.203.193 code: 200 user_agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML  like Gecko) Chrome/92.155.155.155 Safari/537.36 SafeLine-CE/v8-4-0',
         'text/apache_access',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\home\\sub1.domain1.com\\logs\\sub1.domain1.com.access_log',
         '-'],
        ['2025-04-29T05:28:00.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET / HTTP/2 from: 71.237.203.193 code: 404 user_agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML  like Gecko) Chrome/92.155.155.155 Safari/537.36 SafeLine-CE/v8-4-0',
         'text/apache_access',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\home\\sub1.domain1.com\\logs\\sub1.domain1.com.access_log',
         '-'],
        ['2025-04-29T05:28:00.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET / HTTP/2 from: 71.237.203.193 code: 200 user_agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML  like Gecko) Chrome/92.155.155.155 Safari/537.36 SafeLine-CE/v8-4-0 sqlmap/1.6',
         'text/apache_access',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\home\\sub1.domain1.com\\logs\\sub1.domain1.com.access_log',
         '-']]

    self.CheckRuleNotMatches(rule, rows)

  def testMatchUptimeMonitors(self):
    """Tests Uptime Kuma and HetrixTools."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_web_health_check.yml'])

    rows = [
        ['2025-09-23T00:35:09.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: HEAD / HTTP/1.0 from: 255.102.154.224 code: 302 user_agent: HetrixTools Uptime Monitoring Bot. https://hetrix.tools/uptime-monitoring-bot.html',
         'text/apache_access',
         'GZIP:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\web-access.log.14.gz',
         '-'],
        ['2025-09-23T00:35:31.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET /1.php HTTP/1.0 from: 255.102.154.224 code: 302 user_agent: Uptime-Kuma/1.23.13',
         'text/apache_access',
         'GZIP:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\web-access.log.14.gz',
         '-'],
        ['2025-09-23T00:35:10.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: HEAD /1.php HTTP/1.0 from: 255.102.154.224 code: 302 referer: https://sub1.domain1.com/ user_agent: HetrixTools Uptime Monitoring Bot. https://hetrix.tools/uptime-monitoring-bot.html',
         'text/apache_access',
         'GZIP:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\web-access.log.14.gz',
         '-'],
        ['2025-09-23T00:35:31.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET / HTTP/1.0 from: 255.102.154.224 code: 302 user_agent: Uptime-Kuma/1.23.13',
         'text/apache_access',
         'GZIP:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\web-access.log.14.gz',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testNoMatchUptimeMonitorsChanged(self):
    """Tests changed copies: parameters, a PHP file in a folder, POST, a 404 and text after the user agent."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_web_health_check.yml'])

    rows = [
        ['2025-09-23T00:35:31.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET /1.php?cmd=id HTTP/1.0 from: 255.102.154.224 code: 302 user_agent: Uptime-Kuma/1.23.13',
         'text/apache_access',
         'GZIP:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\web-access.log.14.gz',
         '-'],
        ['2025-09-23T00:35:31.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET /uploads/1.php HTTP/1.0 from: 255.102.154.224 code: 302 user_agent: Uptime-Kuma/1.23.13',
         'text/apache_access',
         'GZIP:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\web-access.log.14.gz',
         '-'],
        ['2025-09-23T00:35:31.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: POST /1.php HTTP/1.0 from: 255.102.154.224 code: 302 user_agent: Uptime-Kuma/1.23.13',
         'text/apache_access',
         'GZIP:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\web-access.log.14.gz',
         '-'],
        ['2025-09-23T00:35:09.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: HEAD / HTTP/1.0 from: 255.102.154.224 code: 404 user_agent: HetrixTools Uptime Monitoring Bot. https://hetrix.tools/uptime-monitoring-bot.html',
         'text/apache_access',
         'GZIP:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\web-access.log.14.gz',
         '-'],
        ['2025-09-23T00:35:09.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: HEAD / HTTP/1.0 from: 255.102.154.224 code: 302 user_agent: HetrixTools Uptime Monitoring Bot. https://hetrix.tools/uptime-monitoring-bot.html sqlmap/1.6',
         'text/apache_access',
         'GZIP:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\web-access.log.14.gz',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
