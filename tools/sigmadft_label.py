#!/usr/bin/env python3
"""
sigmadft_label.py - Label a Plaso CSV timeline using atlas rules.

Detection replicates SigmaDFT (https://github.com/forensic-timeline/sigmadft):
  - each row is matched as the text
        "{timestamp_desc}-{source} {message} {source}-{source_long}-{parser}"
  - rule `detection.keywords` may be a plain list or a dict keyed by modifiers
    such as '|all|re':
        re  -> each keyword is a regex (re.search), otherwise substring match
        all -> every keyword must match, otherwise any keyword is enough
  - instead of one `keywords` entry, a rule may define several keyword groups
    (`keywords_group_1`, `keywords_group_2`, ..., same format as `keywords`)
    combined by `condition` with and / or / not / parentheses, e.g.
        condition: keywords_group_1 and (keywords_group_2 or keywords_group_3)
  - `logsource` is not used for filtering (same as SigmaDFT); `condition` is
    only used for keyword groups.

Output: the input CSV with all rows kept, plus a `label` column holding
`high_level_event.type` of every matching rule (fallback: rule `title`),
joined with "; ". Rows matching no rule get an empty label.

Standalone: needs only Python 3.9+ and PyYAML. Rules are discovered under
../rules relative to this script, so the atlas folder can be moved anywhere.

Usage:
    python tools/sigmadft_label.py -i timeline.csv -o labeled.csv [-r RULES_DIR]
"""

import argparse
import csv
import re
import sys
import time
from pathlib import Path

import yaml

LABEL_COLUMN = "label"
LABEL_SEPARATOR = "; "
DEFAULT_RULES_DIR = Path(__file__).resolve().parent.parent / "rules"


def discover_rules(rules_dir: Path):
    """All *.yml / *.yaml files under rules_dir, sorted like SigmaDFT."""
    files = list(rules_dir.rglob("*.yml")) + list(rules_dir.rglob("*.yaml"))
    return sorted(files, key=lambda p: "/" + str(p.relative_to(rules_dir)))


def load_keywords(value, path: Path):
    """Parse one keywords value (list, string or {'|mods': [...]}) into a matcher dict."""
    keywords = value
    modifiers = []
    if isinstance(keywords, dict):
        modifier_key = next(iter(keywords))
        if modifier_key.startswith("|"):
            modifiers = [m for m in modifier_key.split("|") if m]
            keywords = keywords[modifier_key]
    if isinstance(keywords, str):
        keywords = [keywords]
    if not keywords:
        raise ValueError("at least one keyword is required")

    use_regex = "re" in modifiers
    patterns = []
    for kw in keywords:
        kw = str(kw)
        if use_regex:
            try:
                patterns.append(re.compile(kw))
            except re.error as e:
                print(f"  ! Invalid regex in {path.name}: `{kw}`: {e}")
                patterns.append(None)  # never matches, like SigmaDFT
        else:
            patterns.append(kw)

    return {"patterns": patterns, "use_regex": use_regex, "require_all": "all" in modifiers}


def keywords_match(keywords, text: str) -> bool:
    if keywords["use_regex"]:
        results = (p is not None and p.search(text) is not None for p in keywords["patterns"])
    else:
        results = (p in text for p in keywords["patterns"])
    return all(results) if keywords["require_all"] else any(results)


CONDITION_TOKEN = re.compile(r"\s*(\(|\)|[A-Za-z_][A-Za-z0-9_]*)\s*")


def parse_condition(condition, group_names):
    """Parse a condition into a nested tuple tree.

    Grammar (precedence not > and > or):
        expr := term ('or' term)* ; term := factor ('and' factor)*
        factor := 'not' factor | '(' expr ')' | <group name>
    Tree nodes: ('or', a, b), ('and', a, b), ('not', a), ('group', name).
    """
    if not isinstance(condition, str) or not condition.strip():
        raise ValueError("condition is required for keyword groups")
    text = condition.strip()
    tokens, position = [], 0
    while position < len(text):
        match = CONDITION_TOKEN.match(text, position)
        if not match:
            raise ValueError(f"invalid condition syntax at '{text[position:]}'")
        tokens.append(match.group(1))
        position = match.end()
    state = {"i": 0}

    def peek():
        return tokens[state["i"]] if state["i"] < len(tokens) else None

    def take():
        token = peek()
        state["i"] += 1
        return token

    def expr():
        node = term()
        while peek() == "or":
            take()
            node = ("or", node, term())
        return node

    def term():
        node = factor()
        while peek() == "and":
            take()
            node = ("and", node, factor())
        return node

    def factor():
        token = take()
        if token == "not":
            return ("not", factor())
        if token == "(":
            node = expr()
            if take() != ")":
                raise ValueError(f"missing ')' in condition '{condition}'")
            return node
        if token is None or token in ("and", "or", ")"):
            raise ValueError(f"unexpected '{token}' in condition '{condition}'")
        if token not in group_names:
            raise ValueError(f"condition refers to unknown keyword group '{token}'")
        return ("group", token)

    tree = expr()
    if state["i"] != len(tokens):
        raise ValueError(f"unexpected '{tokens[state['i']]}' in condition '{condition}'")
    return tree


def evaluate_condition(node, groups, text: str) -> bool:
    kind = node[0]
    if kind == "group":
        return keywords_match(groups[node[1]], text)
    if kind == "not":
        return not evaluate_condition(node[1], groups, text)
    if kind == "and":
        return evaluate_condition(node[1], groups, text) and evaluate_condition(node[2], groups, text)
    return evaluate_condition(node[1], groups, text) or evaluate_condition(node[2], groups, text)


def load_rule(path: Path):
    """Parse one rule into its label and keyword matcher(s)."""
    with open(path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f)

    if not isinstance(data, dict):
        raise ValueError("rule file is not a YAML mapping")

    detection = data.get("detection", {})
    if not isinstance(detection, dict):
        raise ValueError("detection must be a mapping")

    hle = data.get("high_level_event")
    label = (hle or {}).get("type") if isinstance(hle, dict) else None
    if not label:
        label = data.get("title") or path.stem

    rule = {"title": data.get("title", path.stem), "label": str(label)}

    group_names = [name for name in detection if name != "condition"]
    if group_names and group_names != ["keywords"]:
        rule["groups"] = {name: load_keywords(detection[name], path) for name in group_names}
        rule["condition"] = parse_condition(detection.get("condition"), rule["groups"])
    else:
        rule["keywords"] = load_keywords(detection.get("keywords", []), path)
    return rule


def rule_matches(rule, text: str) -> bool:
    if "groups" in rule:
        return evaluate_condition(rule["condition"], rule["groups"], text)
    return keywords_match(rule["keywords"], text)


def event_text(row):
    """Same text SigmaDFT matches against: type + evidence + plugin."""
    r = row + [""] * (8 - len(row))
    return f"{r[1]}-{r[2]} {r[4]} {r[2]}-{r[3]}-{r[5]}"


def main():
    ap = argparse.ArgumentParser(description="Label a Plaso CSV timeline with atlas rules (SigmaDFT matching).")
    ap.add_argument("-i", "--input", required=True, help="input Plaso CSV")
    ap.add_argument("-o", "--output", required=True, help="output labeled CSV")
    ap.add_argument("-r", "--rules", default=str(DEFAULT_RULES_DIR),
                    help=f"rules directory (default: {DEFAULT_RULES_DIR})")
    args = ap.parse_args()

    start = time.time()
    rules_dir = Path(args.rules)
    if not rules_dir.is_dir():
        sys.exit(f"Rules directory not found: {rules_dir}")

    rules = []
    for path in discover_rules(rules_dir):
        try:
            rules.append(load_rule(path))
            print(f"  ✓ Loaded rule: {path.relative_to(rules_dir)}")
        except Exception as e:
            print(f"  ✗ Skipped {path.relative_to(rules_dir)}: {e}")
    print(f"Loaded {len(rules)} rules")

    csv.field_size_limit(1000000)
    counts = {r["title"]: 0 for r in rules}
    total = labeled = 0

    Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    with open(args.input, "r", encoding="utf-8", newline="") as fin, \
         open(args.output, "w", encoding="utf-8", newline="") as fout:
        reader = csv.reader(fin)
        writer = csv.writer(fout)

        header = next(reader, None)
        if header is None:
            sys.exit("Input CSV is empty")
        writer.writerow(header + [LABEL_COLUMN])

        for row in reader:
            total += 1
            text = event_text(row)
            labels = []
            for rule in rules:
                if rule_matches(rule, text):
                    counts[rule["title"]] += 1
                    if rule["label"] not in labels:
                        labels.append(rule["label"])
            if labels:
                labeled += 1
            writer.writerow(row + [LABEL_SEPARATOR.join(labels)])

    print("Matches per rule:")
    for title, n in counts.items():
        if n:
            print(f"  {n:>7}  {title}")
    print(f"Rows: {total}, labeled: {labeled}, unlabeled: {total - labeled}")
    print(f"Output: {args.output} ({time.time() - start:.3f} s)")


if __name__ == "__main__":
    main()
