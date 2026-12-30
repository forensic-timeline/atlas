#!/usr/bin/env python3
"""Tests for the lnx_kernel_hardware_init rule (Linux Kernel Hardware Initialization)."""

import unittest

from tests import test_lib


class LnxKernelHardwareInitRuleTest(test_lib.RuleTestCase):
  """Tests for the lnx_kernel_hardware_init rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_kernel_hardware_init.yml'])
    rows = self._ReadTestData(['linux', 'debian', 'lnx_kernel_hardware_init.csv'])

    self.assertEqual(len(rows), 2)
    self.CheckRuleMatches(rule, rows)

  def testMatchKernelParts(self):
    """Tests the start of kernel parts and drivers."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_kernel_hardware_init.yml'])

    rows = [
        ['2025-04-03T02:37:59.210666+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[kernel] NET: Registered PF_INET protocol family',
         'text/syslog',
         'GZIP:/var/log/syslog.4.gz',
         '-'],
        ['2025-04-02T22:04:36.377041+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [kernel] Kernel command line: BOOT_IMAGE=/vmlinuz-6.8.0-57-generic root=/dev/mapper/ubuntu--vg-ubuntu--lv ro',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@0c05ac37dabe4d40abe6a27779439bf1-00000000000004fe-000631d2d6c4c4fc.journal',
         '-'],
        ['2025-04-02T22:04:40.146960+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[kernel] vmwgfx 0000:00:0f.0: [drm] Capabilities: cursor  cursor bypass  alpha cursor  pitchlock  irq mask  traces  command buffers  command buffers 2  gbobject  dx  hp cmd queue  no bb restriction  cap2 register  ',
         'text/syslog',
         'GZIP:/var/log/kern.log.4.gz',
         '-']]

    self.CheckRuleMatches(rule, rows)

  def testNoMatch(self):
    """Tests plugged in USB devices, promiscuous mode and AppArmor messages."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_kernel_hardware_init.yml'])

    rows = [
        ['2025-05-26T02:32:41.673996+00:00',
         'Content Modification Time',
         'LOG',
         'Systemd journal',
         'kuncen [kernel] usb 2-2: Product: VMware Virtual USB Mouse',
         'systemd_journal',
         'EXT:/var/log/journal/e3e606ddd31a476e9e1cfb6169388a31/system@13d7e024a35342ed904ef23fe341e064-00000000000097cf-00063600c31d064a.journal',
         '-'],
        ['2025-05-26T02:53:50.867116+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[kernel] e1000e 0000:02:00.0 ens160: entered promiscuous mode',
         'text/syslog',
         'EXT:/var/log/kern.log.1',
         '-'],
        ['2025-05-26T02:24:31.194237+00:00',
         'Content Modification Time',
         'LOG',
         'Log File',
         '[kernel] audit: type=1400 audit(1748226271.191:168): apparmor="DENIED" operation="capable" class="cap" profile="/snap/snapd/24509/usr/lib/snapd/snap-confine" pid=2979 comm="snap-confine" capability=12  capname="net_admin"',
         'text/syslog',
         'EXT:/var/log/kern.log.1',
         '-']]

    self.CheckRuleNotMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
