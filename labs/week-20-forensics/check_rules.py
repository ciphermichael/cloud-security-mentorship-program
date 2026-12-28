"""Try runtime rules on recorded events, without Falco and without a server.

    python check_rules.py rules.yaml live
    python check_rules.py assignment/rules.yaml assignment/case

It reads a small part of the language of Falco: rules, macros, lists, the words
and, or, not, in, contains, startswith, endswith, exists, and the signs = and !=.
Anything else is an error here, although the real Falco may know it.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

import yaml
from check_timeline import answers_for, mark

WORDS = re.compile(r"""\s*("[^"]*"|'[^']*'|!=|[=(),]|[^\s=!(),"']+)""")
Event = dict[str, Any]


class Condition:
    """Reads a condition from left to right, and decides about one event."""

    def __init__(self, text: str, macros: dict[str, str], lists: dict[str, list[str]]) -> None:
        self.words: list[str] = []
        self.macros, self.lists, self.position = macros, lists, 0
        end = 0
        while text[end:].strip():
            if not (match := WORDS.match(text, end)):
                raise ValueError(f"cannot read: {text[end:].strip()[:30]}")
            self.words.append(match[1])
            end = match.end()

    def next(self, expected: str = "") -> str:
        if self.position >= len(self.words):
            raise ValueError(
                f"the condition ends too early{expected and f', {expected} is missing'}"
            )
        word = self.words[self.position]
        if expected and word != expected:
            raise ValueError(f"expected {expected} and found {word}")
        self.position += 1
        return word

    def peek(self) -> str:
        return self.words[self.position] if self.position < len(self.words) else ""

    def matches(self, event: Event) -> bool:
        self.position = 0
        result = self.either(event)
        if self.peek():
            raise ValueError(f"did not expect {self.peek()}")
        return result

    def either(self, event: Event) -> bool:
        result = self.both(event)
        while self.peek() == "or":
            self.next()
            result = self.both(event) or result
        return result

    def both(self, event: Event) -> bool:
        result = self.single(event)
        while self.peek() == "and":
            self.next()
            result = self.single(event) and result
        return result

    def single(self, event: Event) -> bool:
        word = self.next()
        if word == "not":
            return not self.single(event)
        if word == "(":
            result = self.either(event)
            self.next(")")
            return result
        if word in self.macros:
            return Condition(self.macros[word], self.macros, self.lists).matches(event)
        if word not in event:
            raise ValueError(f"no macro and no field of these events: {word}")
        value = event[word]
        text = str(value).lower() if isinstance(value, bool) else str(value)
        operator = self.next()
        if operator == "exists":
            return text != ""
        if operator == "in":
            return text in self.many()
        other = self.next().strip("\"'")
        answers = {
            "=": text == other,
            "!=": text != other,
            "contains": other in text,
            "startswith": text.startswith(other),
            "endswith": text.endswith(other),
        }
        if operator not in answers:
            raise ValueError(f"unknown here: {operator}")
        return answers[operator]

    def many(self) -> list[str]:
        self.next("(")
        found: list[str] = []
        while (word := self.next()) != ")":
            if word != ",":
                found += self.lists.get(word, [word.strip("\"'")])
        return found


def alarms(rules: Path, events: list[Event]) -> list[tuple[str, Event]]:
    items = yaml.safe_load(rules.read_text(encoding="utf-8"))
    macros = {item["macro"]: item["condition"] for item in items if "macro" in item}
    lists = {item["list"]: [str(x) for x in item["items"]] for item in items if "list" in item}
    found = []
    for item in items:
        if "rule" not in item:
            continue
        for field in ("desc", "output", "priority"):
            if not item.get(field):
                raise ValueError(f"the rule '{item['rule']}' has no {field}")
        try:
            condition = Condition(item["condition"], macros, lists)
            found += [(item["rule"], event) for event in events if condition.matches(event)]
        except ValueError as error:
            raise ValueError(f"{item['rule']}: {error}") from error
    return found


def main() -> int:
    parser = argparse.ArgumentParser(description="Try runtime rules on recorded events.")
    parser.add_argument("rules", type=Path)
    parser.add_argument("case", type=Path)
    options = parser.parse_args()
    try:
        case, answers = answers_for(options.case)
        known = set(json.loads(answers.read_text(encoding="utf-8"))["runtime"])
        text = (options.case / "runtime.jsonl").read_text(encoding="utf-8")
        found = alarms(options.rules, [json.loads(line) for line in text.splitlines()])
    except KeyError as error:
        print(f"error: {error} is missing", file=sys.stderr)
        return 2
    except (OSError, ValueError, TypeError, AttributeError, yaml.YAMLError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    good = 0
    for rule, event in found:
        right = mark(case, f"{rule}|{event['id']}") in known
        good += right
        print(f"{'attack     ' if right else 'FALSE ALARM'} {rule}: {event['id']} {event['text']}")
    print(f"{good} of {len(known)} attacks found, {len(found) - good} false alarm(s).")
    return 0 if good == len(known) == len(found) else 1


if __name__ == "__main__":
    sys.exit(main())
