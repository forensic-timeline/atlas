#!/usr/bin/env python3
"""Shared functionality for atlas rule tests.

Modelled after plaso tests/test_lib.py and tests/parsers/test_lib.py:
test data lives in the top level test_data/ folder and is referenced by path
segments; a missing test data file skips the test instead of failing it.

Rule matching replicates SigmaDFT and is provided by tools/sigmadft_label.py,
so the tests only need Python 3.9+ and PyYAML (no SigmaDFT install).
"""

import base64
import binascii
import csv
import os
import re
import sys
import unittest
from urllib.parse import unquote_plus

ATLAS_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
RULES_PATH = os.path.join(ATLAS_PATH, 'rules')
TEST_DATA_PATH = os.path.join(ATLAS_PATH, 'test_data')
TOOLS_PATH = os.path.join(ATLAS_PATH, 'tools')

if TOOLS_PATH not in sys.path:
  sys.path.insert(0, TOOLS_PATH)

import sigmadft_label  # type: ignore  # noqa: E402  (found via TOOLS_PATH)

# Column names of a Plaso CSV (l2tcsv dynamic) timeline as used in the datasets.
PLASO_COLUMNS = [
    'datetime', 'timestamp_desc', 'source', 'source_long',
    'message', 'parser', 'display_name', 'tag']

csv.field_size_limit(10_000_000)

_REQUEST_URI = re.compile(r'http_request:\s+\S+\s+(\S+)')
_QUERY_VALUE = re.compile(r'[?&][^=\s&]+=([^&\s]+)')
_PHP_BASE64 = re.compile(r'base64_decode\(\s*\\*[\'"]([A-Za-z0-9+/=]+)\\*[\'"]\s*\)')
_BASE64_VALUE = re.compile(r'[A-Za-z0-9+/]{4,}={0,2}')


def _DecodeBase64(value):
  """Decodes a base64 value to text, or returns None if it is not base64 text."""
  if not _BASE64_VALUE.fullmatch(value):
    return None
  try:
    text = base64.b64decode(value + '=' * (-len(value) % 4), validate=True).decode('utf-8')
  except (binascii.Error, UnicodeDecodeError, ValueError):
    return None
  return text if text.isprintable() else None


def DecodeRows(rows):
  """Simple payload decoding for rules that match decoded payloads.

  Mirrors the output of sigmadft -d (``message [DECODED: text]``) for the
  payloads in the test data: base64 in base64_decode("...") and base64 query
  string values of an HTTP request (URL decoded first). Unlike sigmadft, no
  other encodings and no command keyword scoring are used.

  Args:
    rows (list[list[str]]): log rows in the Plaso column format.

  Returns:
    list[list[str]]: copies of the rows with the decoded text appended to the
        message, rows without a base64 payload unchanged.
  """
  decoded_rows = []
  for row in rows:
    message = row[4]
    values = _PHP_BASE64.findall(message)
    uri = _REQUEST_URI.search(message)
    if uri:
      values.extend(unquote_plus(v) for v in _QUERY_VALUE.findall(uri.group(1)))
    decoded = next((t for t in map(_DecodeBase64, values) if t), None)
    row = list(row)
    if decoded:
      row[4] = f'{message} [DECODED: {" ".join(decoded.split())}]'
    decoded_rows.append(row)
  return decoded_rows


class RuleTestCase(unittest.TestCase):
  """The unit test case for an atlas rule."""

  maxDiff = None

  def _GetRuleFilePath(self, path_segments):
    """Retrieves the path of a rule file.

    Args:
      path_segments (list[str]): path segments inside the rules directory.

    Returns:
      str: path of the rule file.
    """
    return os.path.join(RULES_PATH, *path_segments)

  def _GetTestFilePath(self, path_segments):
    """Retrieves the path of a test data file.

    Args:
      path_segments (list[str]): path segments inside the test data directory.

    Returns:
      str: path of the test data file.
    """
    return os.path.join(TEST_DATA_PATH, *path_segments)

  def _SkipIfPathNotExists(self, path):
    """Skips the test if the path does not exist.

    Args:
      path (str): path of a test data file.

    Raises:
      SkipTest: if the path does not exist.
    """
    if not os.path.exists(path):
      filename = os.path.basename(path)
      raise unittest.SkipTest(f'missing test file: {filename:s}')

  def _LoadRule(self, path_segments):
    """Loads a rule.

    Args:
      path_segments (list[str]): path segments inside the rules directory.

    Returns:
      dict: rule as loaded by sigmadft_label.load_rule().
    """
    path = self._GetRuleFilePath(path_segments)
    self.assertTrue(os.path.isfile(path), f'missing rule file: {path:s}')
    return sigmadft_label.load_rule(sigmadft_label.Path(path))

  def _ReadTestData(self, path_segments):
    """Reads the log rows of a test data CSV file.

    The header of the CSV file must be the Plaso columns.

    Args:
      path_segments (list[str]): path segments inside the test data directory.

    Returns:
      list[list[str]]: log rows, without the header.
    """
    path = self._GetTestFilePath(path_segments)
    self._SkipIfPathNotExists(path)

    with open(path, 'r', encoding='utf-8', newline='') as file_object:
      rows = list(csv.reader(file_object))

    self.assertTrue(rows, f'empty test file: {path:s}')
    self.assertEqual(rows[0], PLASO_COLUMNS)
    return rows[1:]

  def CheckRuleMatches(self, rule, rows):
    """Checks that every log row matches the rule.

    Args:
      rule (dict): rule as returned by _LoadRule().
      rows (list[list[str]]): log rows in the Plaso column format.
    """
    for index, row in enumerate(rows):
      with self.subTest(row=index):
        self.assertTrue(
            sigmadft_label.rule_matches(rule, sigmadft_label.event_text(row)),
            f'row {index:d} does not match rule: {row[4][:150]:s}')

  def CheckRuleNotMatches(self, rule, rows):
    """Checks that no log row matches the rule.

    Args:
      rule (dict): rule as returned by _LoadRule().
      rows (list[list[str]]): log rows in the Plaso column format.
    """
    for index, row in enumerate(rows):
      with self.subTest(row=index):
        self.assertFalse(
            sigmadft_label.rule_matches(rule, sigmadft_label.event_text(row)),
            f'row {index:d} unexpectedly matches rule: {row[4][:150]:s}')
