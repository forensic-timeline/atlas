#!/usr/bin/env python3
"""Tests for the lnx_audit_service_session rule (Linux Audit Record of Services and Sessions)."""

import unittest

from tests import test_lib


class LnxAuditServiceSessionRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_audit_service_session rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_audit_service_session.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'lnx_audit_service_session.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testNoMatch(self):
    """Tests the stop of auditd and a failed sudo authentication."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_audit_service_session.yml'])

    rows = [
        ['2025-04-12T12:15:38.612916+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[kernel] audit: type=1131 audit(1744460138.611:370): pid=1 uid=0 auid=4294967295 ses=4294967295 subj=unconfined msg=\'unit=auditd comm="systemd" exe="/usr/lib/systemd/systemd" hostname=? addr=? terminal=? res=success\'',
         'text/syslog',
         'GZIP:/var/log/kern.log.3.gz',
         '-'],
        ['2025-04-12T13:54:29.367658+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[kernel] audit: type=1100 audit(1744466069.366:933): pid=36094 uid=1000 auid=1000 ses=6 subj=unconfined msg=\'op=PAM:authentication grantors=? acct="kenny" exe="/usr/bin/sudo" hostname=? addr=? terminal=/dev/pts/0 res=failed\'',
         'text/syslog',
         'GZIP:/var/log/kern.log.3.gz',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
