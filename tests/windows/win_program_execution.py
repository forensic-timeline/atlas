#!/usr/bin/env python3
"""Tests for the win_program_execution rule (Windows Program Execution)."""

import unittest

from tests import test_lib


class WinProgramExecutionRuleTest(test_lib.RuleTestCase):
  """Tests for the win_program_execution rule."""

  def testMatch(self):
    """Tests that every test data row (Prefetch, BAM) matches the rule."""
    rule = self._LoadRule(['windows', 'win_program_execution.yml'])
    rows = self._ReadTestData(['windows', 'win_program_execution.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testMatchUserAssistAndPca(self):
    """Tests a UserAssist entry and a Program Compatibility Assistant log line."""
    rule = self._LoadRule(['windows', 'win_program_execution.yml'])

    rows = [
        ['2023-12-26 00:38:58.293000+00:00',
         'Last Time Executed',
         'REG',
         'UserAssist Registry Key',
         '[HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist\\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\\Count] UserAssist entry: 14 Value name: C:\\Users\\User\\Downloads\\Firefox Installer.exe Count: 1 Application focus count: 0 Application focus duration: 0',
         'winreg/userassist',
         'NTFS:\\Users\\User\\NTUSER.DAT',
         '-'],
        ['2023-12-26 00:39:14.473000+00:00',
         'Last Time Executed',
         'LOG',
         'Program Compatibility Assistant (PCA) Log',
         '[C:\\Users\\User\\Downloads\\Firefox Installer.exe] was executed - ',
         'winpca_dic',
         'NTFS:\\Windows\\appcompat\\pca\\PcaAppLaunchDic.txt',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testNoMatchNotExecuted(self):
    """Tests Amcache and AppCompatCache entries, whose time is not an execution time."""
    rule = self._LoadRule(['windows', 'win_program_execution.yml'])

    rows = [
        ['2023-12-26 00:41:49.590683+00:00',
         'Content Modification Time',
         'REG',
         'Registry Key',
         '[\\Root\\InventoryApplicationFile\\setup-stub.exe|dd66fc2561b2d795] BinFileVersion: [REG_SZ] 1.0.0.0 BinProductVersion: [REG_SZ] 1.0.0.0 BinaryType: [REG_SZ] pe32_i386 FileId: [REG_SZ] 0000676eb262d5af80ffaef21b84e2b708b8bed788b0 Language: [REG_DWORD_LE] 1033 LinkDate: [REG_SZ] 07/24/2021 22:21:04 LowerCaseLongPath: [REG_SZ] c:\\users\\user\\appdata\\local\\temp\\7zsc2993177\\setup-stub.exe Name: [REG_SZ] setup-stub.exe OriginalFileName: [REG_SZ] setup-stub.exe ProductName: [REG_SZ] firefox ProductVersion: [REG_SZ] 121.0 ProgramId: [REG_SZ] 00062aee3bf5b031d985321dd0a4ca99818f00000904 Publisher: [REG_SZ] mozilla corporation Size: [REG_QWORD] 563792 Usn: [REG_QWORD] 273229640 Version: [REG_SZ] 121.0',
         'winreg/amcache',
         'NTFS:\\Windows\\appcompat\\Programs\\Amcache.hve',
         '-'],
        ['2023-12-26 00:42:30.268470+00:00',
         'File Last Modification Time',
         'REG',
         'AppCompatCache Registry Key',
         '[HKEY_LOCAL_MACHINE\\System\\ControlSet001\\Control\\Session Manager\\AppCompatCache] Cached entry: 9 Path: C:\\Users\\User\\AppData\\Local\\Temp\\nsz9DFA.tmp\\download.exe',
         'winreg/appcompatcache',
         'NTFS:\\Windows\\System32\\config\\SYSTEM',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
