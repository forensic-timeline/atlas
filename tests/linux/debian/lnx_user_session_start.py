#!/usr/bin/env python3
"""Tests for the lnx_user_session_start rule (Linux User Session Start)."""

import unittest

from tests import test_lib


class LnxUserSessionStartRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_user_session_start rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_user_session_start.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'lnx_user_session_start.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testMatchOlderSystemd(self):
    """Tests the lines of the system manager and of the user manager (older systemd)."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_user_session_start.yml'])

    # Source: AIT-LDS v2 host russellmitchell.
    rows = [
        ['2022-01-21T10:39:33.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] Starting User Manager for UID 1002...',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.4',
         '-'],
        ['2022-01-21T10:39:33.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] Started User Manager for UID 1002.',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.4',
         '-'],
        ['2022-01-21T10:39:33.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] Started Session 100 of user jhall.',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.4',
         '-'],
        ['2022-01-21T10:39:33.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 14371] Listening on GnuPG cryptographic agent (ssh-agent emulation).',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.4',
         '-'],
        ['2022-01-21T10:39:33.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 14371] Reached target Default.',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.4',
         '-'],
        ['2022-01-21T10:39:33.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 14371] Startup finished in 100ms.',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.4',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testMatchNewerSystemd(self):
    """Tests the format of the newer systemd."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_user_session_start.yml'])

    # Source: the 2025 Linux dataset.
    rows = [
        ['2025-04-02T15:06:31.233972+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd  pid: 1] Finished user-runtime-dir@1000.service - User Runtime Directory /run/user/1000.',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@0c05ac37dabe4d40abe6a27779439bf1-0000000000000c44-000631ccfad4f969.journal',
         '-'],
        ['2025-04-02T15:06:31.295807+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd  pid: 1377] Queued start job for default target default.target.',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/user-1000@0c05ac37dabe4d40abe6a27779439bf1-0000000000000c56-000631ccff94cf3f.journal',
         '-'],
        ['2025-04-02T15:06:31.302009+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd  pid: 1377] Created slice app.slice - User Application Slice.',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/user-1000@0c05ac37dabe4d40abe6a27779439bf1-0000000000000c56-000631ccff94cf3f.journal',
         '-'],
        ['2025-04-02T15:06:31.323890+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd  pid: 1377] Reached target default.target - Main User Target.',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/user-1000@0c05ac37dabe4d40abe6a27779439bf1-0000000000000c56-000631ccff94cf3f.journal',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testNoMatch(self):
    """Tests the boot of the system (pid 1) and the end of a user session."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_user_session_start.yml'])

    # Source: AIT-LDS v2 host russellmitchell and the 2025 Linux dataset.
    rows = [
        ['2022-01-21T08:05:20.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 7710] Reached target Shutdown.',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\syslog.4',
         '-'],
        ['2025-04-02T17:21:50.999731+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd  pid: 1] Listening on uuidd.socket - UUID daemon activation socket.',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@0c05ac37dabe4d40abe6a27779439bf1-0000000000000c44-000631ccfad4f969.journal',
         '-'],
        ['2025-04-02T22:04:39.748071+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd  pid: 1] Reached target basic.target - Basic System.',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@0c05ac37dabe4d40abe6a27779439bf1-00000000000004fe-000631d2d6c4c4fc.journal',
         '-'],
        ['2025-04-02T19:37:04.369307+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [systemd  pid: 41020] Closed dbus.socket - D-Bus User Message Bus Socket.',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@0c05ac37dabe4d40abe6a27779439bf1-0000000000000c44-000631ccfad4f969.journal',
         '-']]

    self.CheckRuleNotMatches(rule, rows)

  def testMatchRuntimeDirectory(self):
    """Tests the runtime directory of the user without the unit name."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_user_session_start.yml'])

    rows = [
        ['2025-04-29T05:34:30.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] Starting User Runtime Directory /run/user/0...',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-'],
        ['2025-04-29T05:34:30.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] Finished User Runtime Directory /run/user/0.',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testNoMatchRuntimeDirectoryRemoved(self):
    """Tests the removal of the runtime directory."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_user_session_start.yml'])

    rows = [
        ['2025-04-29T05:34:44.000000+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[systemd  pid: 1] Stopping User Runtime Directory /run/user/0...',
         'text/syslog_traditional',
         'OS:D:\\0experiment\\1-1-plaso-sec\\data\\evidences\\var\\log\\syslog',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
