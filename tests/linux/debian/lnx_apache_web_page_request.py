#!/usr/bin/env python3
"""Tests for the lnx_apache_web_page_request rule (Linux Apache Web Page Request)."""

import unittest

from tests import test_lib


class LnxApacheWebPageRequestRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_apache_web_page_request rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_apache_web_page_request.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'lnx_apache_web_page_request.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testMatchAjaxAndNotModified(self):
    """Tests a WordPress AJAX POST and a cached static file (code 304)."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_apache_web_page_request.yml'])

    # Source: AIT-LDS v2 hosts russellmitchell and fox (dataset/linux/ait-v2-*.csv).
    rows = [
        ['2022-01-21T07:32:09.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: POST /wp-admin/admin-ajax.php HTTP/1.1 from: 172.19.131.174 code: 200 referer: https://intranet.smith.russellmitchell.com/?p=5 user_agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML  like Gecko) HeadlessChrome/97.0.4692.71 Safari/537.36',
         'text/apache_access',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\intranet.smith.russellmitchell.com-access.log.4',
         '-'],
        ['2022-01-15T12:40:50.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET /wp-content/plugins/wpdiscuz/assets/third-party/font-awesome-5.13.0/webfonts/fa-solid-900.woff2 HTTP/1.1 from: 172.17.130.196 code: 304 referer: https://intranet.price.fox.org/wp-content/plugins/wpdiscuz/assets/third-party/font-awesome-5.13.0/css/fa.min.css?ver=7.0.4 user_agent: Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:86.0) Gecko/20100101 Firefox/86.0',
         'text/apache_access',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\intranet.price.fox.org-access.log.5',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testMatchWordPress(self):
    """Tests the requests WordPress sends to its own site (home page and wp-cron.php)."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_apache_web_page_request.yml'])

    # Source: AIT-LDS v2 host russellmitchell; the last row has a synthetic sigmadft -d suffix.
    rows = [
        ['2022-01-21T05:55:27.000000+00:00', 'Recorded Time', 'LOG', 'Apache Access Log',
         'http_request: GET / HTTP/1.1 from: 10.143.2.4 code: 200 user_agent: WordPress/5.8.3; https://intranet.smith.russellmitchell.com',
         'text/apache_access', 'OS:/var/log/apache2/access.log', '-'],
        ['2022-01-21T05:55:27.000000+00:00', 'Recorded Time', 'LOG', 'Apache Access Log',
         'http_request: POST /wp-cron.php?doing_wp_cron=1642744522.0821399688720703125000 HTTP/1.1 from: 10.143.2.4 code: 200 user_agent: WordPress/5.8.3; https://intranet.smith.russellmitchell.com',
         'text/apache_access', 'OS:/var/log/apache2/access.log', '-'],
        ['2022-01-21T05:55:27.000000+00:00', 'Recorded Time', 'LOG', 'Apache Access Log',
         'http_request: POST /wp-cron.php HTTP/1.1 from: 10.143.2.4 code: 200 user_agent: WordPress/5.8.3; https://intranet.smith.russellmitchell.com',
         'text/apache_access', 'OS:/var/log/apache2/access.log', '-'],
        ['2022-01-21T05:55:27.000000+00:00', 'Recorded Time', 'LOG', 'Apache Access Log',
         'http_request: POST /wp-cron.php?doing_wp_cron=1642744522.0821399688720703125000 HTTP/1.1 from: 10.143.2.4 code: 200 user_agent: WordPress/5.8.3; https://intranet.smith.russellmitchell.com [DECODED: x]',
         'text/apache_access', 'OS:/var/log/apache2/access.log', '-']]

    self.CheckRuleMatches(rule, rows)

  def testMatchUnreadableDecodedText(self):
    """Tests browser requests with a value that sigmadft -d wrongly decodes as base64."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_apache_web_page_request.yml'])

    # Source: AIT-LDS v2 host santos (events 825 and 844), message as written by sigmadft -d.
    rows = [
        ['2022-01-14T12:10:11.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET /wp-includes/js/dist/dom-ready.min.js?ver=71883072590656bf22c74c7b887df3dd HTTP/1.1 from: 172.21.128.119 code: 200 referer: https://intranet.smith.santos.com/wp-admin/ user_agent: Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:86.0) Gecko/20100101 Firefox/86.0 [DECODED: \ufffd_<\ufffdN\ufffd\ufffd\ufffd:\ufffd\ufffd\ufffdg;\ufffd\ufffd\ufffd\ufffd\ufffd\ufffd\x7fw]]',
         'text/apache_access',
         'OS:/var/log/apache2/access.log',
         '-'],
        ['2022-01-14T12:10:12.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET /wp-admin/admin-ajax.php?action=dashboard-widgets&widget=dashboard_primary&pagenow=dashboard HTTP/1.1 from: 172.21.128.119 code: 200 referer: https://intranet.smith.santos.com/wp-admin/ user_agent: Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:86.0) Gecko/20100101 Firefox/86.0 [DECODED: u\ufffd!n\ufffd\ufffdw\x08\ufffd\ufffd\ufffdl]',
         'text/apache_access',
         'OS:/var/log/apache2/access.log',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testNoMatchWordPressUserAgent(self):
    """Tests other requests that use a WordPress user agent."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_apache_web_page_request.yml'])

    # Synthetic rows: a web shell path as in the 2025 Linux dataset, a non-timestamp parameter, an extra parameter,
    # a 404 and a user agent with appended text.
    rows = [
        ['2022-01-21T05:55:27.000000+00:00', 'Recorded Time', 'LOG', 'Apache Access Log',
         'http_request: POST /1.php?a=1 HTTP/1.1 from: 71.34.77.255 code: 200 user_agent: WordPress/6.4.2; https://sub9.domain1.com',
         'text/apache_access', 'OS:/var/log/apache2/access.log', '-'],
        ['2022-01-21T05:55:27.000000+00:00', 'Recorded Time', 'LOG', 'Apache Access Log',
         'http_request: POST /wp-cron.php?doing_wp_cron=whoami HTTP/1.1 from: 10.143.2.4 code: 200 user_agent: WordPress/5.8.3; https://intranet.smith.russellmitchell.com',
         'text/apache_access', 'OS:/var/log/apache2/access.log', '-'],
        ['2022-01-21T05:55:27.000000+00:00', 'Recorded Time', 'LOG', 'Apache Access Log',
         'http_request: POST /wp-cron.php?doing_wp_cron=1642744522.08&cmd=id HTTP/1.1 from: 10.143.2.4 code: 200 user_agent: WordPress/5.8.3; https://intranet.smith.russellmitchell.com',
         'text/apache_access', 'OS:/var/log/apache2/access.log', '-'],
        ['2022-01-21T05:55:27.000000+00:00', 'Recorded Time', 'LOG', 'Apache Access Log',
         'http_request: GET / HTTP/1.1 from: 10.143.2.4 code: 404 user_agent: WordPress/5.8.3; https://intranet.smith.russellmitchell.com',
         'text/apache_access', 'OS:/var/log/apache2/access.log', '-'],
        ['2022-01-21T05:55:27.000000+00:00', 'Recorded Time', 'LOG', 'Apache Access Log',
         'http_request: GET / HTTP/1.1 from: 10.143.2.4 code: 200 user_agent: WordPress/5.8.3; https://intranet.smith.russellmitchell.com; verifying pingback from 10.0.0.1',
         'text/apache_access', 'OS:/var/log/apache2/access.log', '-']]

    self.CheckRuleNotMatches(rule, rows)

  def testNoMatchOtherRequests(self):
    """Tests a tool user agent (the wpDiscuz exploit), a 404 and a browser with an appended token (Edge)."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_apache_web_page_request.yml'])

    # Source: AIT-LDS v2 hosts russellmitchell and fox, and the 2025 Linux dataset.
    rows = [
        ['2022-01-24T03:58:20.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: POST /wp-admin/admin-ajax.php HTTP/1.1 from: 172.19.131.174 code: 200 user_agent: python-requests/2.27.1',
         'text/apache_access',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\intranet.smith.russellmitchell.com-access.log.2',
         '-'],
        ['2022-01-15T06:20:20.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET /favicon.ico HTTP/1.1 from: 10.35.35.202 code: 404 referer: http://intranet.price.fox.org/ user_agent: Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:86.0) Gecko/20100101 Firefox/86.0',
         'text/apache_access',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\intranet.price.fox.org-access.log.5',
         '-'],
        ['2025-04-29T05:38:52.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: POST /7.php HTTP/1.1 from: 71.34.77.255 code: 200 referer: http://sub9.domain1.com user_agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML  like Gecko) Chrome/115.0.5790.171 Safari/537.36 Edg/115.0.1901.203',
         'text/apache_access',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\home\\sub9.domain1.com\\logs\\sub9.domain1.com.access_log.2025_04_29',
         '-']]

    self.CheckRuleNotMatches(rule, rows)

  def testNoMatchExcluded(self):
    """Tests that excluded requests do not match even with a browser user agent."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_apache_web_page_request.yml'])

    # Synthetic rows: the web shell request of russellmitchell, path traversal, SQL injection
    # and a payload decoded by sigmadft -d, all with a headless Chrome user agent.
    rows = [
        ['2022-01-24T03:58:23.000000+00:00', 'Recorded Time', 'LOG', 'Apache Access Log',
         'http_request: GET /wp-content/uploads/2022/01/ekmkimzkps-1642996700.9285.php?wp_meta=WyJ3aG9hbWkiXQ%3D%3D HTTP/1.1 from: 172.19.131.174 code: 200 user_agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML  like Gecko) HeadlessChrome/97.0.4692.71 Safari/537.36',
         'text/apache_access', 'OS:/var/log/apache2/access.log', '-'],
        ['2022-01-24T03:58:23.000000+00:00', 'Recorded Time', 'LOG', 'Apache Access Log',
         'http_request: GET /index.php?file=../../../../etc/passwd HTTP/1.1 from: 172.19.131.174 code: 200 user_agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML  like Gecko) HeadlessChrome/97.0.4692.71 Safari/537.36',
         'text/apache_access', 'OS:/var/log/apache2/access.log', '-'],
        ['2022-01-24T03:58:23.000000+00:00', 'Recorded Time', 'LOG', 'Apache Access Log',
         'http_request: GET /?p=5%20UNION%20SELECT%201 HTTP/1.1 from: 172.19.131.174 code: 200 user_agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML  like Gecko) HeadlessChrome/97.0.4692.71 Safari/537.36',
         'text/apache_access', 'OS:/var/log/apache2/access.log', '-'],
        ['2022-01-24T03:58:23.000000+00:00', 'Recorded Time', 'LOG', 'Apache Access Log',
         'http_request: GET /?q=d2hvYW1p HTTP/1.1 from: 172.19.131.174 code: 200 user_agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML  like Gecko) HeadlessChrome/97.0.4692.71 Safari/537.36 [DECODED: whoami]',
         'text/apache_access', 'OS:/var/log/apache2/access.log', '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
