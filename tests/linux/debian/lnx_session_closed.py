#!/usr/bin/env python3
"""Tests for the lnx_session_closed rule (Linux Session Closed)."""

import unittest

from tests import test_lib


class LnxSessionClosedRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_session_closed rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_session_closed.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'lnx_session_closed.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testMatchLogout(self):
    """Tests the systemd and logind lines of one SSH logout (older systemd)."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_session_closed.yml'])

    # Source: AIT-LDS v2 host russellmitchell.
    rows = [
        ['2022-01-21T08:05:20.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd-logind  pid: 957] Removed session 29.',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\auth.log.1',
         '-'],
        ['2022-01-21T08:05:20.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] Removed slice User Slice of jhall.',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.4',
         '-'],
        ['2022-01-21T08:05:20.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] Stopped User Manager for UID 1002.',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.4',
         '-'],
        ['2022-01-21T08:05:20.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] Stopping User Manager for UID 1002...',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.4',
         '-'],
        ['2022-01-21T08:05:20.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] user@1002.service: Killing process 13903 (kill) with signal SIGKILL.',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.4',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testMatchOtherFormats(self):
    """Tests the newer systemd format and other PAM services and line formats."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_session_closed.yml'])

    # Source: the 2025 Linux dataset.
    rows = [
        ['2025-04-02T19:37:04.403715+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd  pid: 1] Removed slice user-123.slice - User Slice of UID 123.',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@0c05ac37dabe4d40abe6a27779439bf1-0000000000000c44-000631ccfad4f969.journal',
         '-'],
        ['2025-04-02T15:09:16.744314+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [sudo  pid: 1436] pam_unix(sudo:session): session closed for user root',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/user-1000@0c05ac37dabe4d40abe6a27779439bf1-0000000000000c56-000631ccff94cf3f.journal',
         '-'],
        ['2025-04-02T19:36:54.713680+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [gdm-launch-environment]  pid: 41013] pam_unix(gdm-launch-environment:session): session closed for user gdm',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@0c05ac37dabe4d40abe6a27779439bf1-0000000000000c44-000631ccfad4f969.journal',
         '-'],
        ['2025-04-29T05:34:32.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[sshd] [943296]: pam_unix(sshd:session): session closed for user root',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\auth.log',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testMatchUserManager(self):
    """Tests the lines of the systemd instance of the user when the session ends."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_session_closed.yml'])

    # Source: AIT-LDS v2 host russellmitchell and the 2025 Linux dataset.
    rows = [
        ['2022-01-21T08:05:20.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 7710] Closed GnuPG cryptographic agent (ssh-agent emulation).',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.4',
         '-'],
        ['2022-01-21T08:05:20.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 7710] Stopped target Default.',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.4',
         '-'],
        ['2022-01-21T08:05:20.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 7710] Reached target Shutdown.',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.4',
         '-'],
        ['2022-01-21T08:05:20.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 7710] Starting Exit the Session...',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.4',
         '-'],
        ['2022-01-21T08:05:20.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 7710] Received SIGRTMIN+24 from PID 13903 (kill).',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.4',
         '-'],
        ['2025-04-02T19:37:04.401937+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd  pid: 1] Stopped user-runtime-dir@123.service - User Runtime Directory /run/user/123.',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@0c05ac37dabe4d40abe6a27779439bf1-0000000000000c44-000631ccfad4f969.journal',
         '-'],
        ['2025-04-02T19:37:04.369307+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd  pid: 41020] Closed dbus.socket - D-Bus User Message Bus Socket.',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@0c05ac37dabe4d40abe6a27779439bf1-0000000000000c44-000631ccfad4f969.journal',
         '-'],
        ['2025-04-02T19:37:04.346211+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd  pid: 41020] Stopped target default.target - Main User Target.',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@0c05ac37dabe4d40abe6a27779439bf1-0000000000000c44-000631ccfad4f969.journal',
         '-'],
        ['2025-04-02T19:37:04.385860+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd  pid: 41020] Removed slice app.slice - User Application Slice.',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@0c05ac37dabe4d40abe6a27779439bf1-0000000000000c44-000631ccfad4f969.journal',
         '-'],
        ['2025-04-02T19:37:04.386002+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd  pid: 41020] Finished systemd-exit.service - Exit the Session.',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@0c05ac37dabe4d40abe6a27779439bf1-0000000000000c44-000631ccfad4f969.journal',
         '-'],
        ['2025-04-02T19:37:04.345833+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd  pid: 41020] Activating special unit exit.target...',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@0c05ac37dabe4d40abe6a27779439bf1-0000000000000c44-000631ccfad4f969.journal',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testNoMatchSystem(self):
    """Tests the shutdown of the system (pid 1) and the start of a user session."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_session_closed.yml'])

    # Source: AIT-LDS v2 host russellmitchell and the 2025 Linux dataset.
    rows = [
        ['2025-04-02T17:21:50.999595+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd  pid: 1] Closed uuidd.socket - UUID daemon activation socket.',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@0c05ac37dabe4d40abe6a27779439bf1-0000000000000c44-000631ccfad4f969.journal',
         '-'],
        ['2025-04-02T19:37:51.216780+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd  pid: 1] Stopped target basic.target - Basic System.',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@0c05ac37dabe4d40abe6a27779439bf1-0000000000000c44-000631ccfad4f969.journal',
         '-'],
        ['2025-04-02T19:37:51.205173+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd  pid: 1] Reached target shutdown.target - System Shutdown.',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@0c05ac37dabe4d40abe6a27779439bf1-0000000000000c44-000631ccfad4f969.journal',
         '-'],
        ['2022-01-21T10:39:33.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 14371] Reached target Default.',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.4',
         '-']]

    self.CheckRuleNotMatches(rule, rows)

  def testNoMatch(self):
    """Tests another killed service, cron, an opened session, a login line and another killed process."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_session_closed.yml'])

    # Source: the 2025 Linux dataset and russellmitchell; the last row is synthetic.
    rows = [
        ['2025-05-17T15:26:26.337923+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd  pid: 1] apache2.service: Killing process 31936 (apache2) with signal SIGKILL.',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@299b8f2643544e1aafbac44f20d3f3ab-000000000000428d-000635563ad33d81.journal',
         '-'],
        ['2025-04-02T15:15:01.257942+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [CRON  pid: 1748] pam_unix(cron:session): session closed for user root',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@0c05ac37dabe4d40abe6a27779439bf1-0000000000000c44-000631ccfad4f969.journal',
         '-'],
        ['2025-04-02T15:09:02.654805+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [sudo  pid: 1436] pam_unix(sudo:session): session opened for user root(uid=0) by kenny(uid=1000)',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/user-1000@0c05ac37dabe4d40abe6a27779439bf1-0000000000000c56-000631ccff94cf3f.journal',
         '-'],
        ['2022-01-21T10:39:33.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] Started User Manager for UID 1002.',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.4',
         '-'],
        ['2022-01-21T08:05:20.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] user@1002.service: Killing process 13903 (bash) with signal SIGKILL.',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.4',
         '-']]

    self.CheckRuleNotMatches(rule, rows)

  def testMatchLoggedOut(self):
    """Tests a session logged out and its scope ended."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_session_closed.yml'])

    rows = [
        ['2026-08-22T13:29:44.000000+07:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd-logind  pid: 933] Session 3 logged out. Waiting for processes to exit.',
         'text/syslog_traditional',
         'OS:evidences\\\\auth.log',
         '-'],
        ['2026-08-22T13:35:18.000000+07:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] session-c1.scope: Deactivated successfully.',
         'text/syslog_traditional',
         'OS:evidences\\\\syslog',
         '-'],
        ['2025-04-29T05:34:34.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] session-44428.scope: Consumed 1.414s CPU time.',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-'],
        ['2025-04-02T19:37:47.945610+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd  pid: 1] Stopping session-38.scope - Session 38 of User kenny...',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@0c05ac37dabe4d40abe6a27779439bf1-0000000000000c44-000631ccfad4f969.journal',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testNoMatchOtherScopeLines(self):
    """Tests the start of a session and a reload requested from a session."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_session_closed.yml'])

    rows = [
        ['2025-04-02T15:06:31.324764+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd  pid: 1] Started session-2.scope - Session 2 of User kenny.',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@0c05ac37dabe4d40abe6a27779439bf1-0000000000000c44-000631ccfad4f969.journal',
         '-'],
        ['2025-04-02T17:01:16.798121+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         "kuncen [systemd  pid: 1] Reloading requested from client PID 2044 ('systemctl') (unit session-2.scope)...",
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@0c05ac37dabe4d40abe6a27779439bf1-0000000000000c44-000631ccfad4f969.journal',
         '-']]

    self.CheckRuleNotMatches(rule, rows)

  def testMatchRuntimeDirectory(self):
    """Tests the end of the runtime directory, user manager and user slice."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_session_closed.yml'])

    rows = [
        ['2025-04-29T05:34:44.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] Stopping User Runtime Directory /run/user/0...',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-'],
        ['2025-04-29T05:34:44.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] Stopped User Runtime Directory /run/user/0.',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-'],
        ['2025-04-29T05:34:44.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] run-user-0.mount: Deactivated successfully.',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-'],
        ['2025-04-29T05:34:44.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] user-runtime-dir@0.service: Deactivated successfully.',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-'],
        ['2025-04-29T05:34:44.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] user@0.service: Deactivated successfully.',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-'],
        ['2025-04-29T05:34:44.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] user-0.slice: Consumed 1.527s CPU time.',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testNoMatchRuntimeDirectoryCreated(self):
    """Tests the creation of the runtime directory and the end of another service."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_session_closed.yml'])

    rows = [
        ['2025-04-29T05:34:30.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] Starting User Runtime Directory /run/user/0...',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-'],
        ['2025-04-29T06:10:34.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] dovecot.service: Deactivated successfully.',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
