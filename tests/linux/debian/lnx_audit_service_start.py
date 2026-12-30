#!/usr/bin/env python3
"""Tests for the lnx_audit_service_start rule (Linux Audit Service Start)."""

import unittest

from tests import test_lib


class LnxAuditServiceStartRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_audit_service_start rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_audit_service_start.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'lnx_audit_service_start.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testMatchAuditd(self):
    """Tests the messages of auditd and augenrules."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_audit_service_start.yml'])

    rows = [
        ['2026-08-22T13:29:44.000000+07:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[auditd  pid: 1631] Init complete  auditd 3.0.7 listening for events (startup state enable)',
         'text/syslog_traditional',
         'OS:evidences\\\\syslog',
         '-'],
        ['2026-08-22T13:29:44.000000+07:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[auditd  pid: 1631] No plugins found  not dispatching events',
         'text/syslog_traditional',
         'OS:evidences\\\\syslog',
         '-'],
        ['2026-08-22T13:29:44.000000+07:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[augenrules  pid: 1634] /sbin/augenrules: No change',
         'text/syslog_traditional',
         'OS:evidences\\\\syslog',
         '-'],
        ['2026-08-22T13:29:44.000000+07:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[augenrules  pid: 1651] No rules',
         'text/syslog_traditional',
         'OS:evidences\\\\syslog',
         '-'],
        ['2026-08-22T13:29:44.000000+07:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[augenrules  pid: 1651] enabled 1',
         'text/syslog_traditional',
         'OS:evidences\\\\syslog',
         '-'],
        ['2026-08-22T13:29:44.000000+07:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[augenrules  pid: 1651] backlog_limit 8192',
         'text/syslog_traditional',
         'OS:evidences\\\\syslog',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testNoMatchStop(self):
    """Tests that the stop of auditd does not match."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_audit_service_start.yml'])

    rows = [
        ['2025-04-12T12:15:38.578043+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] Stopping auditd.service - Security Auditing Service...',
         'text/syslog',
         'GZIP:/var/log/syslog.3.gz',
         '-'],
        ['2025-04-12T12:15:38.610835+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[auditd  pid: 23238] The audit daemon is exiting.',
         'text/syslog',
         'GZIP:/var/log/syslog.3.gz',
         '-'],
        ['2025-04-12T12:15:38.612365+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] Stopped auditd.service - Security Auditing Service.',
         'text/syslog',
         'GZIP:/var/log/syslog.3.gz',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
