# atlas

Atlas of events: Sigma-style rules for reconstructing high-level forensic events
from [Plaso](https://github.com/log2timeline/plaso) CSV timelines.

The atlas covers **normal** system and user activity (e.g. a logon, launching a
browser, a web search, a scheduled job). Rules use a neutral title,
`level: informational` and non-attack tags/category.

## Repository layout

```
atlas/
├── rules/                  # the rules (*.yml)
│   ├── linux/debian/       # flat folder, file names start with lnx_
│   └── windows/            # flat folder, file names start with win_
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

The Linux and the Windows folder can each be used on their own. A rule that
applies to both, such as a web visit, therefore exists in both folders
(`lnx_web_visit.yml` and `win_web_visit.yml`); keep the two versions in step.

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

# only the Windows rules
python tools/sigmadft_label.py -i timeline.csv -o timeline_labeled.csv -r rules/windows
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

With `sigmadft -d` a decoded payload is appended to the message as
`[DECODED: ...]`, so a rule can match it or exclude it
(`lnx_apache_web_page_request`). Test data keeps the original message;
`test_lib.DecodeRows()` can decode it in a test before matching.

## Adding a rule

A new rule always consists of **three files**: the rule, its test data and its
unit test. The unit tests fail when one of them is missing.

### 1. Write the rule

Create `rules/<path>/<name>.yml` (Sigma format plus the SigmaDFT fields; see the
existing rules as examples). Generate a new `id` (UUID v4), e.g.:

```bash
python -c "import uuid; print(uuid.uuid4())"
```

Name a Windows rule that is based on an event ID documented by Microsoft
`win_<EventID>_<description>.yml`, otherwise name it after what it detects. If the
rule applies to both Linux and Windows, add it to both folders.

`high_level_event.keys` is optional: without it SigmaDFT fills generic keys for the
type of log (`Process`, `PID` and `Message` for syslog; the request fields for web
logs; `Message` for other logs). If the rule does list a key whose `source` does not
exist yet, add an extractor function with that exact name to SigmaDFT
`src/sigmadft/analyses/detection/extractors.py`.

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
  `tests/linux/debian/lnx_youtube_watch.py`:

  ```python
  def testNoMatch(self):
    """Tests that a page visited from a /watch URL does not match."""
    rule = self._LoadRule(['linux', 'debian', 'lnx_youtube_watch.yml'])

    # Source: dataset/linux/full/timeline_full.csv
    # (https://zenodo.org/records/15708611)
    rows = [
        ['2025-05-26T02:39:00.505294+00:00', 'Last Visited Time', 'WEBHIST', ...]]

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
