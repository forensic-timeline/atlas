#!/usr/bin/env python3
"""Tests that every rule has test data and a test file.

For a rule rules/<path>/<name>.yml there must be:
  test_data/<path>/<name>.csv  (log rows the rule must detect)
  tests/<path>/<name>.py       (unit test of the rule)
and every test data file must belong to a rule.
"""

import os
import unittest

from tests import test_lib

TESTS_PATH = os.path.join(test_lib.ATLAS_PATH, 'tests')


def _ListFiles(base_path, extensions):
  """Lists files under base_path as relative paths without extension."""
  names = set()
  for root, _, filenames in os.walk(base_path):
    for filename in filenames:
      stem, extension = os.path.splitext(filename)
      if extension in extensions:
        relative = os.path.relpath(os.path.join(root, stem), base_path)
        names.add(relative.replace(os.sep, '/'))
  return names


class RuleCoverageTest(unittest.TestCase):
  """Tests that every rule has test data and a test file."""

  def setUp(self):
    """Makes preparations before running an individual test."""
    self._rules = _ListFiles(test_lib.RULES_PATH, ('.yml', '.yaml'))

  def testEveryRuleHasTestData(self):
    """Tests that every rule has a test data CSV file."""
    test_data = _ListFiles(test_lib.TEST_DATA_PATH, ('.csv',))
    self.assertEqual(sorted(self._rules - test_data), [])

  def testEveryRuleHasTestFile(self):
    """Tests that every rule has a unit test file."""
    test_files = _ListFiles(TESTS_PATH, ('.py',))
    self.assertEqual(sorted(self._rules - test_files), [])

  def testNoOrphanTestData(self):
    """Tests that every test data CSV file belongs to a rule."""
    test_data = _ListFiles(test_lib.TEST_DATA_PATH, ('.csv',))
    self.assertEqual(sorted(test_data - self._rules), [])


if __name__ == '__main__':
  unittest.main()
