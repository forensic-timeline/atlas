# atlas

Atlas of events: Sigma-style rules for reconstructing high-level forensic events
from [Plaso](https://github.com/log2timeline/plaso) CSV timelines.

The atlas covers both **threat** events (e.g. web shell activity, authentication
failures) and **normal** user activity (e.g. launching a browser, a web search).
Rules for normal activity use a neutral title, `level: informational` and
non-attack tags/category.

## Repository layout

```
atlas/
├── rules/                  # the rules (*.yml)
│   ├── linux/debian/...
│   └── windows/            # flat folder, grouped by file name prefix
├── test_data/              # one CSV per rule, same relative path as the rule
├── tests/                  # one unit test per rule, same relative path as the rule
│   ├── test_lib.py         # shared test helpers (RuleTestCase)
│   └── rule_coverage.py    # every rule must have test data and a test file
├── tools/
│   └── sigmadft_label.py   # label a Plaso CSV with the rules
└── run_tests.py            # run all unit tests
```

For a rule `rules/<path>/<name>.yml` the matching files are:

| File | Purpose |
|---|---|
| `rules/<path>/<name>.yml` | the rule |
| `test_data/<path>/<name>.csv` | log rows the rule must detect |
| `tests/<path>/<name>.py` | unit test of the rule |

Example: `rules/windows/win_cmd_launch_prefetch.yml`,
`test_data/windows/win_cmd_launch_prefetch.csv`,
`tests/windows/win_cmd_launch_prefetch.py`.

## Requirements

- Python 3.9+
- [PyYAML](https://pypi.org/project/PyYAML/) (`pip install pyyaml`)

The tools and unit tests do not import
[SigmaDFT](https://github.com/forensic-timeline/sigmadft). SigmaDFT is only needed to
produce high-level events (JSON/CSV) from the rules.

## Usage

### Labeling a timeline: `tools/sigmadft_label.py`

Writes the input Plaso CSV back with an extra `label` column, holding the
`high_level_event.type` of every rule that matches the row (fallback: the rule
`title`), joined with `"; "`. Rows that match no rule get an empty label.
Detection replicates SigmaDFT exactly.

```bash
# rules are found automatically in ../rules relative to the script
python tools/sigmadft_label.py -i timeline.csv -o timeline_labeled.csv

# use another rules directory
python tools/sigmadft_label.py -i timeline.csv -o timeline_labeled.csv -r path/to/rules
```

Example output (last column added):

```
datetime,timestamp_desc,source,source_long,message,parser,display_name,tag,label
2023-12-26 00:35:58.625231+00:00,Previous Last Time Executed,LOG,WinPrefetch,Prefetch [CMD.EXE] was executed - run count 3 ...,prefetch,...,-,Command Shell Launch
```

The script prints the number of matches per rule and the number of labeled rows.

## How rules are matched

SigmaDFT (and `sigmadft_label.py`) match every row of the timeline as the text

```
{timestamp_desc}-{source} {message} {source}-{source_long}-{parser}
```

against `detection.keywords`:

- plain list: a keyword matches when it is a **substring** of the text, and the
  rule matches when **any** keyword matches;
- `'|re'`: keywords are regular expressions (`re.search`);
- `'|all'`: **all** keywords must match (`'|all|re'` combines both).

Matching is case-sensitive; start a regex with `(?i)` to ignore case.

A rule that needs several independent matches uses keyword groups instead of a
single `keywords` entry. Each group has the same format as `keywords`; the groups
are numbered and their meaning is written as a comment. `condition` combines
them with `and`, `or`, `not` and parentheses (precedence: not > and > or):

```yaml
detection:
  # keywords_group_1: sudo command log line
  keywords_group_1:
    '|re':
      - '(?i)\bsudo\b.*\bCOMMAND='
  # keywords_group_2: web directory
  keywords_group_2:
    - 'var/www'
    - 'tmp/lscpd'
  # keywords_group_3: executed command
  keywords_group_3:
    '|re':
      - '(?i)COMMAND=(\S*/)?cat(\s|$)'
  condition: keywords_group_1 and keywords_group_2 and keywords_group_3
```

`logsource` is not used for filtering; `condition` is only used with keyword
groups.

Rules under `rules/linux/debian/web/` that look for shell commands in HTTP
requests (`web_req_with_cmd_*`, `web_lfi`) match the payload decoded by
`sigmadft -d` (appended to the message as `[DECODED: ...]`). Their test data
keeps the original message, and the test decodes it with
`test_lib.DecodeRows()` before matching.

## Adding a rule

A new rule always consists of **three files**: the rule, its test data and its
unit test. The unit tests fail when one of them is missing.

### 1. Write the rule

Create `rules/<path>/<name>.yml` (Sigma format plus the SigmaDFT fields; see the
existing rules as examples). Generate a new `id` (UUID v4), e.g.:

```bash
python -c "import uuid; print(uuid.uuid4())"
```

If the rule uses a key whose `source` does not exist yet, add an extractor
function with that exact name to SigmaDFT `sigmadft/utils/util.py`.

### 2. Add test data

Create `test_data/<path>/<name>.csv`:

- the same columns as the Plaso CSV datasets:
  `datetime,timestamp_desc,source,source_long,message,parser,display_name,tag`;
- **1–2 rows** copied unchanged from the dataset, which the rule must detect;
- when there are 2 rows, they should cover different variants (e.g. parser
  `systemd_journal` vs `text/syslog`, Firefox vs Chrome, different keyword
  patterns of the rule);
- only when the artefact is not in any dataset, use a synthetic row that
  follows the Plaso format (as for `win_4688_process_creation.csv`).

Use the labeler to find candidate rows, then copy 1–2 of them:

```bash
python tools/sigmadft_label.py -i dataset.csv -o labeled.csv
```

Example (`test_data/windows/win_cmd_launch_prefetch.csv`):

```csv
datetime,timestamp_desc,source,source_long,message,parser,display_name,tag
2023-12-26 00:35:58.625231+00:00,Previous Last Time Executed,LOG,WinPrefetch,Prefetch [CMD.EXE] was executed - run count 3 path hints: \WINDOWS\SYSTEM32\CMD.EXE hash: 0xCD245F9E volume: 1 [serial number: 0x5CE1DF5A  device path: \VOLUME{01da182ce1985a64-5ce1df5a}],prefetch,NTFS:\Windows\Prefetch\CMD.EXE-CD245F9E.pf,-
```

### 3. Add the unit test

Create `tests/<path>/<name>.py`, named exactly like the rule. Every new folder
under `tests/` needs an empty `__init__.py`. The tests follow the style of the
[Plaso parser tests](https://github.com/log2timeline/plaso/tree/main/tests/parsers).

```python
#!/usr/bin/env python3
"""Tests for the win_cmd_launch_prefetch rule (Command Prompt Launched)."""

import unittest

from tests import test_lib


class WinCmdLaunchPrefetchRuleTest(test_lib.RuleTestCase):
  """Tests for the win_cmd_launch_prefetch rule."""

  def testMatch(self):
    """Tests that every test data row matches the rule."""
    rule = self._LoadRule(['windows', 'win_cmd_launch_prefetch.yml'])
    rows = self._ReadTestData(['windows', 'win_cmd_launch_prefetch.csv'])

    self.assertEqual(len(rows), 1)  # number of rows in the test data CSV
    self.CheckRuleMatches(rule, rows)


if __name__ == '__main__':
  unittest.main()
```

- Class name: the rule name in CamelCase + `RuleTest`.
- `testMatch` is required: the number of test data rows and every row must match.
- Add `testNoMatch` when the rule has a known false positive (or a pattern
  that was tightened). Put the real log rows that must **not** match directly
  in the test, with a comment on where they come from. Example from
  `tests/linux/debian/linux/custom_susp/lnx_user_add.py`:

  ```python
  def testNoMatch(self):
    """Tests that a sudo command merely mentioning useradd does not match."""
    rule = self._LoadRule(['linux', 'debian', 'linux', 'custom_susp', 'lnx_user_add.yml'])

    # Source: 06-user_creation_modification.csv (https://zenodo.org/records/15708611)
    rows = [
        ['2025-05-26T03:00:50.187732+00:00', 'Content Modification Time', 'LOG',
         'Log File',
         '[sudo] kenny : TTY=pts/0 ; PWD=/home/kenny ; USER=root ; '
         'COMMAND=/usr/bin/grep -E \'useradd|new user|new account|added.*group\' '
         '/var/log/auth.log',
         'text/syslog', 'EXT:/var/log/auth.log.1', '-']]

    self.CheckRuleNotMatches(rule, rows)
  ```

Helpers provided by `test_lib.RuleTestCase`:

| Helper | Description |
|---|---|
| `_LoadRule(path_segments)` | loads a rule from `rules/` |
| `_ReadTestData(path_segments)` | reads a CSV from `test_data/`, checks the Plaso header, skips the test if the file is missing |
| `CheckRuleMatches(rule, rows)` | every row must match the rule |
| `CheckRuleNotMatches(rule, rows)` | no row may match the rule |

### 4. Run the tests

From the atlas folder:

```bash
# all tests
python run_tests.py

# one rule
python -m unittest -v tests.windows.win_cmd_launch_prefetch
```

All tests must pass before committing. `tests/rule_coverage.py` also checks
that every rule has a test data CSV and a test file, and that every test data
CSV belongs to a rule.
