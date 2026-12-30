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
    """Tests a tool user agent (the wpDiscuz exploit), a 404 and a browser with an appended token (Avast)."""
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
        ['2025-09-25T03:50:57.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET /3.php HTTP/1.0 from: 255.102.154.224 code: 200 referer: https://login.microsoftonline.com/ user_agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML  like Gecko) Chrome/217.155.110.174 Safari/537.36 Avast/217.155.110.174',
         'text/apache_access',
         'GZIP:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\web-access.log.12.gz',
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

  def testMatchUrlWithSpaces(self):
    """Tests URLs with a list, whose commas Plaso writes as spaces."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_apache_web_page_request.yml'])

    rows = [
        ['2022-01-25T09:53:20.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET /wp-admin/load-scripts.php?c=0&load%5Bchunk_0%5D=hoverIntent regenerator-runtime wp-polyfill wp-hooks&ver=5.8.3 HTTP/1.1 from: 192.168.188.32 code: 200 referer: https://intranet.thomasmurray.shaw.info/wp-admin/ user_agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML  like Gecko) HeadlessChrome/97.0.4692.71 Safari/537.36',
         'text/apache_access',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\intranet.thomasmurray.shaw.info-access.log.6',
         '-'],
        ['2022-01-25T09:53:20.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET /wp-admin/load-styles.php?c=0&dir=ltr&load%5Bchunk_0%5D=dashicons admin-bar common forms admin-menu dashboard list-tables edit revisions media themes about nav-menus wp-pointer widgets&load%5Bchunk_1%5D= site-icon l10n buttons wp-auth-check&ver=5.8.3 HTTP/1.1 from: 192.168.188.32 code: 200 referer: https://intranet.thomasmurray.shaw.info/wp-admin/ user_agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML  like Gecko) HeadlessChrome/97.0.4692.71 Safari/537.36',
         'text/apache_access',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\intranet.thomasmurray.shaw.info-access.log.6',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testNoMatchUrlWithSpaces(self):
    """Tests changed copies: uploaded PHP file, 404 and SQL injection."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_apache_web_page_request.yml'])

    rows = [
        ['2022-01-25T09:53:20.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET /wp-content/uploads/2022/01/a b.php?c=0&load%5Bchunk_0%5D=hoverIntent regenerator-runtime wp-polyfill wp-hooks&ver=5.8.3 HTTP/1.1 from: 192.168.188.32 code: 200 referer: https://intranet.thomasmurray.shaw.info/wp-admin/ user_agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML  like Gecko) HeadlessChrome/97.0.4692.71 Safari/537.36',
         'text/apache_access',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\intranet.thomasmurray.shaw.info-access.log.6',
         '-'],
        ['2022-01-25T09:53:20.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET /wp-admin/load-scripts.php?c=0&load%5Bchunk_0%5D=hoverIntent regenerator-runtime wp-polyfill wp-hooks&ver=5.8.3 HTTP/1.1 from: 192.168.188.32 code: 404 referer: https://intranet.thomasmurray.shaw.info/wp-admin/ user_agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML  like Gecko) HeadlessChrome/97.0.4692.71 Safari/537.36',
         'text/apache_access',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\intranet.thomasmurray.shaw.info-access.log.6',
         '-'],
        ['2022-01-25T09:53:20.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET /wp-admin/load-scripts.php?c=0&load%5Bchunk_0%5D=1 union select 1 2 wp-polyfill wp-hooks&ver=5.8.3 HTTP/1.1 from: 192.168.188.32 code: 200 referer: https://intranet.thomasmurray.shaw.info/wp-admin/ user_agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML  like Gecko) HeadlessChrome/97.0.4692.71 Safari/537.36',
         'text/apache_access',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\intranet.thomasmurray.shaw.info-access.log.6',
         '-']]

    self.CheckRuleNotMatches(rule, rows)

  def testMatchWordPressOptions(self):
    """Tests OPTIONS requests of the WordPress editor to the REST API."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_apache_web_page_request.yml'])

    rows = [
        ['2022-02-04T09:22:44.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: OPTIONS /index.php?rest_route=%2Fwp%2Fv2%2Fpages&_locale=user HTTP/1.1 from: 10.237.1.238 code: 200 referer: https://intranet.mannsmith.harrison.com/wp-admin/post-new.php user_agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML  like Gecko) HeadlessChrome/97.0.4692.71 Safari/537.36',
         'text/apache_access',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\intranet.mannsmith.harrison.com-access.log.5',
         '-'],
        ['2022-02-04T12:26:12.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: OPTIONS /index.php?rest_route=%2Fwp%2Fv2%2Fpages&_locale=user HTTP/1.1 from: 10.237.1.238 code: 200 referer: https://intranet.mannsmith.harrison.com/wp-admin/post-new.php user_agent: Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:86.0) Gecko/20100101 Firefox/86.0',
         'text/apache_access',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\intranet.mannsmith.harrison.com-access.log.5',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testNoMatchOtherOptions(self):
    """Tests changed copies: OPTIONS to other addresses and a 404."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_apache_web_page_request.yml'])

    rows = [
        ['2022-02-04T09:22:44.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: OPTIONS / HTTP/1.1 from: 10.237.1.238 code: 200 referer: https://intranet.mannsmith.harrison.com/wp-admin/post-new.php user_agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML  like Gecko) HeadlessChrome/97.0.4692.71 Safari/537.36',
         'text/apache_access',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\intranet.mannsmith.harrison.com-access.log.5',
         '-'],
        ['2022-02-04T09:22:44.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: OPTIONS /index.php HTTP/1.1 from: 10.237.1.238 code: 200 referer: https://intranet.mannsmith.harrison.com/wp-admin/post-new.php user_agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML  like Gecko) HeadlessChrome/97.0.4692.71 Safari/537.36',
         'text/apache_access',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\intranet.mannsmith.harrison.com-access.log.5',
         '-'],
        ['2022-02-04T09:22:44.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: OPTIONS /index.php?rest_route=%2Fwp%2Fv2%2Fpages&_locale=user HTTP/1.1 from: 10.237.1.238 code: 404 referer: https://intranet.mannsmith.harrison.com/wp-admin/post-new.php user_agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML  like Gecko) HeadlessChrome/97.0.4692.71 Safari/537.36',
         'text/apache_access',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\intranet.mannsmith.harrison.com-access.log.5',
         '-']]

    self.CheckRuleNotMatches(rule, rows)

  def testMatchWordfence(self):
    """Tests the data synchronization of the Wordfence plugin."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_apache_web_page_request.yml'])

    rows = [
        ['2025-04-29T05:29:04.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: POST /?wordfence_syncAttackData=1745904544.2333 HTTP/1.1 from: 71.34.77.255 code: 200 user_agent: WordPress/6.4.2; https://sub4.domain1.com',
         'text/apache_access',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\home\\sub4.domain1.com\\logs\\sub4.domain1.com.access_log',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testNoMatchWordfenceChanged(self):
    """Tests changed copies: another value, another user agent and a PHP file, and a real /1.php request."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_apache_web_page_request.yml'])

    rows = [
        ['2025-04-29T05:29:04.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: POST /?wordfence_syncAttackData=id;1745904544.2333 HTTP/1.1 from: 71.34.77.255 code: 200 user_agent: WordPress/6.4.2; https://sub4.domain1.com',
         'text/apache_access',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\home\\sub4.domain1.com\\logs\\sub4.domain1.com.access_log',
         '-'],
        ['2025-04-29T05:29:04.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: POST /?wordfence_syncAttackData=1745904544.2333 HTTP/1.1 from: 71.34.77.255 code: 200 user_agent: curl/6.4.2; https://sub4.domain1.com',
         'text/apache_access',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\home\\sub4.domain1.com\\logs\\sub4.domain1.com.access_log',
         '-'],
        ['2025-04-29T05:29:04.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: POST /shell.php?wordfence_syncAttackData=1745904544.2333 HTTP/1.1 from: 71.34.77.255 code: 200 user_agent: WordPress/6.4.2; https://sub4.domain1.com',
         'text/apache_access',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\home\\sub4.domain1.com\\logs\\sub4.domain1.com.access_log',
         '-'],
        ['2025-04-29T05:28:01.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: POST /1.php?doing_wp_cron=1745904481.8303749561309814453125 HTTP/1.1 from: 71.34.77.255 code: 200 user_agent: WordPress/6.4.2; https://sub9.domain1.com',
         'text/apache_access',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\home\\sub9.domain1.com\\logs\\sub9.domain1.com.access_log.2025_04_29',
         '-']]

    self.CheckRuleNotMatches(rule, rows)

  def testMatchOtherBrowsers(self):
    """Tests Edge, Opera, Samsung Browser, Safari and the browsers of iPhone and Android."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_apache_web_page_request.yml'])

    rows = [
        ['2025-09-23T00:51:29.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET /3.php HTTP/1.0 from: 255.102.154.224 code: 200 user_agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML  like Gecko) Chrome/217.155.106.155 Safari/537.36 Edg/217.155.106.155',
         'text/apache_access',
         'GZIP:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\web-access.log.14.gz',
         '-'],
        ['2025-09-23T01:50:55.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET /1.php HTTP/1.0 from: 255.102.154.224 code: 302 user_agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML  like Gecko) Chrome/58.155.240.60 Safari/537.36 OPR/2.155.123.44',
         'text/apache_access',
         'GZIP:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\web-access.log.14.gz',
         '-'],
        ['2025-10-03T02:30:32.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET /28.php?mkJur=anon67cdfa98a327&mkID=anon1f748596e1ce&mkSem=1&mkThn=2025&mkKelas=C&mkThnKurikulum=2023 HTTP/1.0 from: 255.102.154.224 code: 200 user_agent: Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML  like Gecko) Chrome/217.155.106.155 Mobile Safari/537.36 EdgA/217.155.106.155',
         'text/apache_access',
         'GZIP:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\web-access.log.4.gz',
         '-'],
        ['2025-09-23T05:32:08.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET /1.php HTTP/1.0 from: 255.102.154.224 code: 302 user_agent: Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML  like Gecko) SamsungBrowser/28.0 Chrome/57.155.29.120 Mobile Safari/537.36',
         'text/apache_access',
         'GZIP:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\web-access.log.14.gz',
         '-'],
        ['2025-09-23T02:54:30.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET /1.php HTTP/1.0 from: 255.102.154.224 code: 302 user_agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML  like Gecko) Version/18.5 Safari/605.1.15',
         'text/apache_access',
         'GZIP:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\web-access.log.14.gz',
         '-'],
        ['2025-09-23T00:41:22.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET / HTTP/1.0 from: 255.102.154.224 code: 302 user_agent: Mozilla/5.0 (iPhone; CPU iPhone OS 16_5_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML  like Gecko) Version/16.5.1 Mobile/15E148 Safari/604.1',
         'text/apache_access',
         'GZIP:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\web-access.log.14.gz',
         '-'],
        ['2025-09-23T01:17:34.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET /1.php HTTP/1.0 from: 255.102.154.224 code: 302 user_agent: Mozilla/5.0 (iPhone; CPU iPhone OS 18_6_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML  like Gecko) CriOS/140.0.7339.122 Mobile/15E148 Safari/604.1',
         'text/apache_access',
         'GZIP:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\web-access.log.14.gz',
         '-'],
        ['2025-09-23T02:59:23.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET /1.php HTTP/1.0 from: 255.102.154.224 code: 302 user_agent: Mozilla/5.0 (iPhone; CPU iPhone OS 17_5_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML  like Gecko) GSA/386.3.809454442 Mobile/15E148 Safari/604.1',
         'text/apache_access',
         'GZIP:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\web-access.log.14.gz',
         '-'],
        ['2025-09-23T06:22:42.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET /1.php HTTP/1.0 from: 255.102.154.224 code: 302 user_agent: Mozilla/5.0 (Android 13; Mobile; rv:143.0) Gecko/143.0 Firefox/143.0',
         'text/apache_access',
         'GZIP:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\web-access.log.14.gz',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testNoMatchOtherBrowsersChanged(self):
    """Tests changed copies of Edge: another tool after the name, a web shell and SQL injection."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_apache_web_page_request.yml'])

    rows = [
        ['2025-09-23T00:51:29.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET /3.php HTTP/1.0 from: 255.102.154.224 code: 200 user_agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML  like Gecko) Chrome/217.155.106.155 Safari/537.36 sqlmap/1.6 Edg/217.155.106.155',
         'text/apache_access',
         'GZIP:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\web-access.log.14.gz',
         '-'],
        ['2025-09-23T00:51:29.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET /wp-content/uploads/2022/01/a.php?x=3.php HTTP/1.0 from: 255.102.154.224 code: 200 user_agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML  like Gecko) Chrome/217.155.106.155 Safari/537.36 Edg/217.155.106.155',
         'text/apache_access',
         'GZIP:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\web-access.log.14.gz',
         '-'],
        ['2025-09-23T00:51:29.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET /?id=1+union+select+1&x=3.php HTTP/1.0 from: 255.102.154.224 code: 200 user_agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML  like Gecko) Chrome/217.155.106.155 Safari/537.36 Edg/217.155.106.155',
         'text/apache_access',
         'GZIP:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\web-access.log.14.gz',
         '-']]

    self.CheckRuleNotMatches(rule, rows)

  def testNoMatchScannerWithBrowserUserAgent(self):
    """Tests attacks of a scanner that uses the user agent of a browser."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_apache_web_page_request.yml'])

    rows = [
        ['2025-09-29T10:07:58.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET /?InternalDir=/../../../../windows&InternalFile=win.ini HTTP/1.0 from: 255.102.154.224 code: 302 user_agent: Mozilla/5.0 (Debian; Linux i686; rv:126.0) Gecko/20100101 Firefox/126.0',
         'text/apache_access',
         'GZIP:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\web-access.log.8.gz',
         '-'],
        ['2025-09-29T21:25:59.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: POST /18.php?%ADd+cgi.force_redirect%3d0+%ADd+cgi.redirect_status_env+%ADd+allow_url_include%3d1+%ADd+auto_prepend_file%3dphp://input HTTP/1.0 from: 255.102.154.224 code: 200 user_agent: Mozilla/5.0 (X11; Linux x86_64; rv:126.0) Gecko/20100101 Firefox/126.0',
         'text/apache_access',
         'GZIP:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\web-access.log.8.gz',
         '-'],
        ['2025-10-02T10:18:32.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET /10.php?page=etc/passwd HTTP/1.0 from: 255.102.154.224 code: 302 user_agent: Mozilla/5.0 (Fedora; Linux x86_64; rv:135.0) Gecko/20100101 Firefox/135.0',
         'text/apache_access',
         'GZIP:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\web-access.log.5.gz',
         '-'],
        ['2025-10-06T00:00:34.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET /10.php?s=/index/index/name/$%7B@phpinfo()%7D HTTP/1.0 from: 255.102.154.224 code: 302 user_agent: Mozilla/5.0 (X11; Linux x86_64; rv:102.0) Gecko/20100101 Firefox/102.0',
         'text/apache_access',
         'GZIP:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\web-access.log.2.gz',
         '-'],
        ['2025-09-29T04:24:46.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET /?rest_route=/lms/stm-lms/order/items&author_id=1&user=1)+AND+%28SELECT+3493+FROM+%28SELECT%28SLEEP%286%29%29%29sauT%29+AND+%283071%3D3071 HTTP/1.0 from: 255.102.154.224 code: 302 user_agent: Mozilla/5.0 (Mac OS X 13_2) AppleWebKit/537.36 (KHTML  like Gecko) Safari/111.0 Safari/537.36',
         'text/apache_access',
         'GZIP:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\web-access.log.8.gz',
         '-'],
        ['2025-09-28T22:49:28.000000+00:00',
         'Recorded Time',
         'LOG',
         'Apache Access Log',
         'http_request: GET /10.php?rest_route=%2Fessential-blocks%2Fv1%2Fproducts&is_frontend=true&attributes={\\"__file\\":\\"/etc%2fpasswd\\"} HTTP/1.0 from: 255.102.154.224 code: 302 user_agent: Mozilla/5.0 (Mac OS X 13_2) AppleWebKit/537.36 (KHTML  like Gecko) Safari/113.0 Safari/537.36',
         'text/apache_access',
         'GZIP:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\apache2\\web-access.log.9.gz',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
