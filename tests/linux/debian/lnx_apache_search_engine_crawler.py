#!/usr/bin/env python3
"""Tests for the lnx_apache_search_engine_crawler rule (Linux Apache Search Engine Crawler)."""

import unittest

from tests import test_lib


class LnxApacheSearchEngineCrawlerRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_apache_search_engine_crawler rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_apache_search_engine_crawler.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'lnx_apache_search_engine_crawler.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testMatchOtherCrawlers(self):
    """Tests other crawlers, whose name is at another place in the user agent."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_apache_search_engine_crawler.yml'])

    rows = [
        ['2025-04-29T05:30:01.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET /category/berita/ HTTP/1.1 from: 71.34.77.255 code: 200 user_agent: Mozilla/5.0 (Linux; Android 5.0) AppleWebKit/537.36 (KHTML  like Gecko) Mobile Safari/537.36 (compatible; Bytespider; spider-feedback@bytedance.com)',
         'text/apache_access',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\home\\sub22.domain1.com\\logs\\sub22.domain1.com.access_log.2025_04_29',
         '-'],
        ['2025-04-29T05:31:26.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET /whdmh/university-of-manchester-bioinformatics.html/?paged=8 HTTP/1.1 from: 71.34.77.255 code: 200 user_agent: Mozilla/5.0 (compatible; Bytespider; spider-feedback@bytedance.com) AppleWebKit/537.36 (KHTML  like Gecko) Chrome/183.155.155.155 Safari/537.36',
         'text/apache_access',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\home\\sub9.domain1.com\\logs\\sub9.domain1.com.access_log.2025_04_29',
         '-'],
        ['2025-04-29T05:48:44.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET /wp-content/uploads/2023/01/786.png HTTP/1.1 from: 71.34.77.255 code: 200 user_agent: Googlebot-Image/1.0',
         'text/apache_access',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\home\\sub22.domain1.com\\logs\\sub22.domain1.com.access_log.2025_04_29',
         '-'],
        ['2025-04-29T05:41:07.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET /wp-sitemap.xml HTTP/1.1 from: 71.34.77.255 code: 200 user_agent: Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)',
         'text/apache_access',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\home\\sub3.domain1.com\\logs\\sub3.domain1.com.access_log.2025_04_29.01',
         '-'],
        ['2025-04-29T05:30:33.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET /agenda/list/?tribe-bar-date=2047-06-14 HTTP/1.1 from: 71.237.203.193 code: 200 user_agent: Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X Build/MMB29P) AppleWebKit/537.36 (KHTML  like Gecko) Chrome/135.0.7049.114 Mobile Safari/537.36 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
         'text/apache_access',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\home\\sub1.domain1.com\\logs\\sub1.domain1.com.access_log',
         '-'],
        ['2025-04-29T06:50:35.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET /?m=202202 HTTP/1.1 from: 71.34.77.255 code: 200 user_agent: CCBot/2.0 (https://commoncrawl.org/faq/)',
         'text/apache_access',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\home\\sub9.domain1.com\\logs\\sub9.domain1.com.access_log.2025_04_29',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testNoMatchAttack(self):
    """Tests an unknown bot and changed copies: a 404, POST, web shell, SQL injection and another tool after the name."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_apache_search_engine_crawler.yml'])

    rows = [
        ['2025-04-29T05:38:35.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET /1701.php HTTP/1.1 from: 71.34.77.255 code: 404 user_agent: ShellBot 2.0',
         'text/apache_access',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\home\\sub8.domain1.com\\logs\\sub8.domain1.com.access_log.2025_04_29',
         '-'],
        ['2025-04-29T05:28:03.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET /eze/loma-palisades-pet-policy.html/?paged=3 HTTP/1.1 from: 71.34.77.255 code: 404 user_agent: Mozilla/5.0 (compatible; SemrushBot/7~bl; +http://www.semrush.com/bot.html)',
         'text/apache_access',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\home\\sub9.domain1.com\\logs\\sub9.domain1.com.access_log.2025_04_29',
         '-'],
        ['2025-04-29T05:28:03.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: POST /eze/loma-palisades-pet-policy.html/?paged=3 HTTP/1.1 from: 71.34.77.255 code: 200 user_agent: Mozilla/5.0 (compatible; SemrushBot/7~bl; +http://www.semrush.com/bot.html)',
         'text/apache_access',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\home\\sub9.domain1.com\\logs\\sub9.domain1.com.access_log.2025_04_29',
         '-'],
        ['2025-04-29T05:28:03.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET /wp-content/uploads/2022/01/a.php?x=eze/loma-palisades-pet-policy.html/?paged=3 HTTP/1.1 from: 71.34.77.255 code: 200 user_agent: Mozilla/5.0 (compatible; SemrushBot/7~bl; +http://www.semrush.com/bot.html)',
         'text/apache_access',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\home\\sub9.domain1.com\\logs\\sub9.domain1.com.access_log.2025_04_29',
         '-'],
        ['2025-04-29T05:28:03.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET /?id=1+union+select+1&x=eze/loma-palisades-pet-policy.html/?paged=3 HTTP/1.1 from: 71.34.77.255 code: 200 user_agent: Mozilla/5.0 (compatible; SemrushBot/7~bl; +http://www.semrush.com/bot.html)',
         'text/apache_access',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\home\\sub9.domain1.com\\logs\\sub9.domain1.com.access_log.2025_04_29',
         '-'],
        ['2025-04-29T05:28:03.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET /eze/loma-palisades-pet-policy.html/?paged=3 HTTP/1.1 from: 71.34.77.255 code: 200 user_agent: Mozilla/5.0 (compatible; SemrushBot/7~bl; +http://www.semrush.com/bot.html) sqlmap/1.6',
         'text/apache_access',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\home\\sub9.domain1.com\\logs\\sub9.domain1.com.access_log.2025_04_29',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
