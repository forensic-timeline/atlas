#!/usr/bin/env python3
"""Script to run the atlas rule tests (modelled after plaso run_tests.py).

Usage (from the atlas folder):
    python run_tests.py
"""

import os
import sys
import unittest


if __name__ == '__main__':
  atlas_path = os.path.dirname(os.path.abspath(__file__))
  os.chdir(atlas_path)
  sys.path.insert(0, atlas_path)

  test_suite = unittest.TestLoader().discover(
      'tests', pattern='*.py', top_level_dir=atlas_path)
  test_results = unittest.TextTestRunner(verbosity=2).run(test_suite)
  if not test_results.wasSuccessful():
    sys.exit(1)
