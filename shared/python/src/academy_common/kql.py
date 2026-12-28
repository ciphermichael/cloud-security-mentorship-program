"""Run a small part of the Kusto Query Language (KQL) on local JSON files.

    python -m academy_common.kql rule.kql --data data --now 2026-12-07T12:00:00Z

It lets learners test Microsoft Sentinel queries without an Azure account. It is
a teaching tool, not a replacement: it supports only the operators and functions
listed in shared/python/README.md, and it refuses everything else, so that a
query is never answered wrongly in silence.

Data is a folder with one JSON Lines file for each table, and schema.json, which
gives the type of every column.
"""

from __future__ import annotations

import argparse
import functools
import json
import math
import re
import sys
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

Row = dict[str, Any]
Table = tuple[list[str], list[Row]]

TOKEN = re.compile(
    r"""(?P<space>\s+|//[^\n]*)
    |(?P<string>@"[^"]*"|@'[^']*'|"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*')
    |(?P<datetime>datetime\([^)]*\))
    |(?P<span>\d+(?:\.\d+)?(?:ms|d|h|m|s)\b)
    |(?P<number>\d+(?:\.\d+)?)
    |(?P<fold>in~)
    |(?P<name>\$?[A-Za-z_]\w*(?:-away\b)?)
    |(?P<symbol>!contains\b|!has\b|!in~|!in\b|!startswith\b|!endswith\b|==|!=|=~|!~|<=|>=|\.\.
        |[-|()\[\],;=<>+*/%.])""",
    re.VERBOSE,
)
INGESTED = "_IngestionTime"
UNITS = {"d": 86400.0, "h": 3600.0, "m": 60.0, "s": 1.0, "ms": 0.001}
EPOCH = datetime(1, 1, 1, tzinfo=UTC)
WORDS = {"has", "contains", "startswith", "endswith", "in", "between", "has_any"}
NEGATED = {"!has", "!contains", "!startswith", "!endswith", "!in", "!in~"}


class KqlError(ValueError):
    """The query is wrong, or uses something this tool does not support."""


def parse_time(text: str) -> datetime:
    try:
        value = datetime.fromisoformat(text)
    except ValueError as error:
        raise KqlError(f"not a date and time: {text!r}") from error
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def text_of(value: Any) -> str:
    """Convert to text as tostring() does. A null becomes an empty string."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "True" if value else "False"
    if isinstance(value, datetime):
        return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f") + "0Z"
    if isinstance(value, (dict, list)):
        return json.dumps(value, separators=(",", ":"))
    return str(value)


def plain_text(value: Any) -> str:
    if isinstance(value, bool):
        raise KqlError("this tool does not turn true or false into text. Use iff() instead.")
    return text_of(value)


def equals(left: Any, right: Any) -> bool | None:
    if left is None or right is None:
        return None if left is right else False
    if isinstance(left, bool) != isinstance(right, bool):
        raise KqlError("a true or false value was compared with another type")
    if type(left) is not type(right) and not (
        isinstance(left, (int, float)) and isinstance(right, (int, float))
    ):
        raise KqlError(f"cannot compare {text_of(left)!r} with {text_of(right)!r}: types differ")
    return bool(left == right)


def negate(value: bool | None) -> bool | None:
    return None if value is None else not value


def has_term(text: str, term: str) -> bool:
    """'has' finds whole terms, which are runs of letters and digits."""
    pattern = r"(?<![A-Za-z0-9])" + re.escape(term) + r"(?![A-Za-z0-9])"
    return re.search(pattern, text, re.IGNORECASE) is not None


TEXT_TESTS: dict[str, Callable[[str, str], bool]] = {
    "has": has_term,
    "contains": lambda a, b: b.lower() in a.lower(),
    "startswith": lambda a, b: a.lower().startswith(b.lower()),
    "endswith": lambda a, b: a.lower().endswith(b.lower()),
}


def bin_value(value: Any, size: Any) -> Any:
    if value is None:
        return None
    if isinstance(value, datetime):
        return EPOCH + timedelta(seconds=(value - EPOCH) // size * size.total_seconds())
    if isinstance(value, timedelta):
        return value // size * size
    return math.floor(value / size) * size


def difference(unit: str, left: datetime, right: datetime) -> int:
    """Count the boundaries crossed, as datetime_diff() does."""
    seconds = {"day": 86400, "hour": 3600, "minute": 60, "second": 1}
    if unit not in seconds:
        raise KqlError("datetime_diff supports day, hour, minute and second")
    size = timedelta(seconds=seconds[unit])
    return (left - EPOCH) // size - (right - EPOCH) // size


def parse_dynamic(value: Any) -> Any:
    if not isinstance(value, str):
        return value
    try:
        return json.loads(value)
    except ValueError:
        return value


def to_int(value: Any) -> int | None:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return None


FUNCTIONS: dict[str, tuple[int, int, Callable[..., Any]]] = {
    "isempty": (1, 1, lambda v: text_of(v) == ""),
    "isnotempty": (1, 1, lambda v: text_of(v) != ""),
    "isnull": (1, 1, lambda v: v is None),
    "isnotnull": (1, 1, lambda v: v is not None),
    "not": (1, 1, negate),
    "tostring": (1, 1, plain_text),
    "toint": (1, 1, to_int),
    "tolower": (1, 1, lambda v: text_of(v).lower()),
    "toupper": (1, 1, lambda v: text_of(v).upper()),
    "strlen": (1, 1, lambda v: len(text_of(v))),
    "strcat": (1, 64, lambda *v: "".join(map(plain_text, v))),
    "split": (2, 2, lambda v, by: text_of(v).split(by)),
    "parse_json": (1, 1, parse_dynamic),
    "todynamic": (1, 1, parse_dynamic),
    "array_length": (1, 1, lambda v: len(v) if isinstance(v, list) else None),
    "set_has_element": (2, 2, lambda v, x: isinstance(v, list) and x in v),
    "coalesce": (2, 64, lambda *v: next((x for x in v if x is not None and x != ""), v[-1])),
    "bin": (2, 2, bin_value),
    "hourofday": (1, 1, lambda v: None if v is None else v.hour),
    "datetime_diff": (3, 3, difference),
    "round": (1, 2, lambda v, n=0: None if v is None else round(float(v), n)),
}


Expression = Callable[[Row], Any]


class Parser:
    """Turn the text of a query into functions, and run them on the tables."""

    def __init__(self, query: str, tables: dict[str, Table], now: datetime) -> None:
        self.tables, self.now = tables, now
        self.values: dict[str, Any] = {}
        self.named: dict[str, Table] = {}
        self.columns: list[str] = []
        self.tokens: list[tuple[str, str]] = []
        position = 0
        while position < len(query):
            match = TOKEN.match(query, position)
            if not match:
                line = query.count("\n", 0, position) + 1
                raise KqlError(f"line {line}: cannot read {query[position : position + 12]!r}")
            position = match.end()
            if match.lastgroup != "space":
                self.tokens.append((str(match.lastgroup), match.group()))
        self.tokens.append(("end", "the end of the query"))
        self.at = 0

    # Reading tokens

    @property
    def text(self) -> str:
        kind, text = self.tokens[self.at]
        return "" if kind == "string" else text

    @property
    def kind(self) -> str:
        return self.tokens[self.at][0]

    def take(self) -> str:
        text = self.tokens[self.at][1]
        self.at += 1
        return text

    def accept(self, *texts: str) -> str | None:
        return self.take() if self.kind != "end" and self.text in texts else None

    def expect(self, text: str) -> None:
        if not self.accept(text):
            raise KqlError(f"expected {text!r} but found {self.tokens[self.at][1]!r}")

    def name(self) -> str:
        if self.kind != "name":
            raise KqlError(f"expected a name but found {self.tokens[self.at][1]!r}")
        return self.take()

    def column(self) -> str:
        name = self.name()
        self.check_column(name)
        return name

    def check_column(self, name: str) -> None:
        if name not in self.columns:
            raise KqlError(f"there is no column named {name!r} here")

    # Statements and operators

    def run(self) -> Table:
        while self.accept("let"):
            name = self.name()
            self.expect("=")
            if self.kind == "name" and (self.text in self.tables or self.text in self.named):
                self.named[name] = self.pipeline()
            else:
                self.columns = []
                self.values[name] = self.expression()({})
            self.expect(";")
        result = self.pipeline()
        self.accept(";")
        if self.kind != "end":
            raise KqlError(f"expected '|' but found {self.tokens[self.at][1]!r}")
        return result

    def source(self) -> Table:
        name = self.name()
        if name not in self.tables and name not in self.named:
            raise KqlError(f"there is no table named {name!r}")
        return self.named.get(name) or self.tables[name]

    def pipeline(self) -> Table:
        columns, rows = self.source()
        self.columns, rows = list(columns), list(rows)
        while self.accept("|"):
            operator = self.name()
            method = getattr(self, "do_" + operator.replace("-", "_"), None)
            if method is None:
                raise KqlError(f"the operator {operator!r} is not supported by this tool")
            rows = method(rows)
        return self.columns, rows

    def do_where(self, rows: list[Row]) -> list[Row]:
        test = self.expression()
        return [row for row in rows if test(row) is True]

    def assignments(self) -> list[tuple[str, Expression]]:
        found = []
        while True:
            start = self.at
            if self.kind == "name" and self.tokens[self.at + 1][1] == "=":
                name = self.take()
                self.take()
            else:
                name = ""
            expression = self.expression()
            if not name:
                if self.at != start + 1:
                    raise KqlError("give each calculated column a name, such as Hour = ...")
                name = self.tokens[start][1]
            found.append((name, expression))
            if not self.accept(","):
                return found

    def do_extend(self, rows: list[Row]) -> list[Row]:
        new = self.assignments()
        self.columns += [name for name, _ in new if name not in self.columns]
        return [{**row, **{name: value(row) for name, value in new}} for row in rows]

    def do_project(self, rows: list[Row]) -> list[Row]:
        new = self.assignments()
        self.columns = [name for name, _ in new]
        return [{name: value(row) for name, value in new} for row in rows]

    def do_project_away(self, rows: list[Row]) -> list[Row]:
        gone = {self.column()}
        while self.accept(","):
            gone.add(self.column())
        self.columns = [name for name in self.columns if name not in gone]
        return [{name: row[name] for name in self.columns} for row in rows]

    def do_distinct(self, rows: list[Row]) -> list[Row]:
        names = [self.column()]
        while self.accept(","):
            names.append(self.column())
        self.columns = names
        unique = {text_of([text_of(row[n]) for n in names]): row for row in reversed(rows)}
        return [{n: row[n] for n in names} for row in reversed(list(unique.values()))]

    def do_count(self, rows: list[Row]) -> list[Row]:
        self.columns = ["Count"]
        return [{"Count": len(rows)}]

    def do_take(self, rows: list[Row]) -> list[Row]:
        return rows[: self.whole_number()]

    do_limit = do_take

    def whole_number(self) -> int:
        if self.kind != "number" or "." in self.text:
            raise KqlError(f"expected a whole number but found {self.tokens[self.at][1]!r}")
        return int(self.take())

    def do_top(self, rows: list[Row]) -> list[Row]:
        count = self.whole_number()
        return self.do_sort(rows)[:count]

    def do_sort(self, rows: list[Row]) -> list[Row]:
        self.expect("by")
        keys: list[tuple[str, bool]] = []
        while True:
            name = self.column()
            keys.append((name, self.accept("asc", "desc") != "asc"))  # KQL sorts downwards
            if not self.accept(","):
                break
        for name, down in reversed(keys):
            present = [row for row in rows if row[name] is not None]
            missing = [row for row in rows if row[name] is None]
            try:
                present.sort(key=lambda row, name=name: row[name], reverse=down)
            except TypeError as error:
                raise KqlError(f"cannot sort by {name!r}") from error
            rows = present + missing if down else missing + present
        return rows

    do_order = do_sort

    def do_summarize(self, rows: list[Row]) -> list[Row]:
        totals: list[tuple[str, Callable[[list[Row]], Row]]] = []
        if self.text != "by":
            while True:
                given = ""
                if self.tokens[self.at + 1][1] == "=":
                    given = self.name()
                    self.take()
                totals.append(self.aggregate(given))
                if not self.accept(","):
                    break
        keys: list[tuple[str, Expression]] = []
        if self.accept("by"):
            while True:
                name = ""
                if self.kind == "name" and self.tokens[self.at + 1][1] == "=":
                    name = self.take()
                    self.take()
                elif self.text == "bin":
                    name = self.tokens[self.at + 2][1]  # KQL keeps the name of the column
                start = self.at
                expression = self.expression()
                if not name and self.at != start + 1:
                    raise KqlError("give each calculated key a name")
                keys.append((name or self.tokens[start][1], expression))
                if not self.accept(","):
                    break
        groups: dict[str, tuple[Row, list[Row]]] = {}
        for row in rows:
            key = {name: value(row) for name, value in keys}
            groups.setdefault(text_of([text_of(v) for v in key.values()]), (key, []))[1].append(row)
        if not rows and not keys:
            groups[""] = ({}, [])
        self.columns = [name for name, _ in keys]
        for names, _ in totals:
            self.columns += [n for n in names.split(",") if n not in self.columns]
        result = []
        for key, members in groups.values():
            for _, total in totals:
                key = {**total(members), **key}
            result.append({name: key[name] for name in self.columns})
        return result

    def aggregate(self, given: str) -> tuple[str, Callable[[list[Row]], Row]]:
        kind = self.name()
        self.expect("(")
        if kind in ("arg_max", "arg_min"):
            order = self.column()
            self.expect(",")
            names = list(self.columns)
            if not self.accept("*"):
                names = [self.column()]
                while self.accept(","):
                    names.append(self.column())
            self.expect(")")
            names = [order, *[n for n in names if n != order]]
            choose = max if kind == "arg_max" else min

            def best(rows: list[Row]) -> Row:
                present = [row for row in rows if row[order] is not None]
                row = choose(present, key=lambda r: r[order]) if present else {}
                return {name: row.get(name) for name in names}

            return ",".join(names), best

        first = self.at
        arguments: list[Expression] = []
        while not self.accept(")"):
            arguments.append(self.expression())
            if self.text != ")":
                self.expect(",")
        short = {"make_set": "set", "make_list": "list"}.get(kind, kind)
        default = f"{short}_"
        if kind not in ("count", "countif"):
            default += self.tokens[first][1]
        compute = AGGREGATES.get(kind)
        needed = {"count": 0, "make_set_if": 2, "dcountif": 2, "sumif": 2}.get(kind, 1)
        if compute is None or len(arguments) != needed:
            raise KqlError(f"{kind!r} is not supported here, or has the wrong number of arguments")
        name = given or default
        return name, lambda rows: {name: compute(rows, *arguments)}

    def do_join(self, rows: list[Row]) -> list[Row]:
        if not self.accept("kind"):
            raise KqlError("write the kind of join, because the default (innerunique) drops rows")
        self.expect("=")
        kind = self.name()
        if kind not in ("inner", "leftouter", "leftanti", "leftsemi"):
            raise KqlError(f"join kind {kind!r} is not supported by this tool")
        left_columns = self.columns
        if self.accept("("):
            right_columns, right_rows = self.pipeline()
            self.expect(")")
        else:
            right_columns, right_rows = self.source()
        self.expect("on")
        pairs = []
        while True:
            if self.accept("$left"):
                self.expect(".")
                left = self.name()
                self.expect("==")
                self.expect("$right")
                self.expect(".")
                pairs.append((left, self.name()))
            else:
                name = self.name()
                pairs.append((name, name))
            if not self.accept(","):
                break
        for left, right in pairs:
            if left not in left_columns or right not in right_columns:
                raise KqlError(f"join: {left!r} or {right!r} is not a column on its side")
        index: dict[tuple[str, ...], list[Row]] = {}
        for row in right_rows:
            index.setdefault(tuple(text_of(row[r]) for _, r in pairs), []).append(row)
        renamed = {}
        for name in right_columns:
            new, number = name, 0
            while new in left_columns or new in renamed.values():
                number += 1
                new = f"{name}{number}"
            renamed[name] = new
        self.columns = left_columns
        if kind in ("inner", "leftouter"):
            self.columns = left_columns + list(renamed.values())
        result = []
        for row in rows:
            found = index.get(tuple(text_of(row[left]) for left, _ in pairs), [])
            if (kind == "leftanti" and not found) or (kind == "leftsemi" and found):
                result.append(row)
            elif kind in ("inner", "leftouter"):
                empty: list[Row] = [{}] if kind == "leftouter" else []
                for other in found or empty:
                    result.append({**row, **{new: other.get(n) for n, new in renamed.items()}})
        return result

    # Expressions, from the weakest operator to the strongest

    def expression(self) -> Expression:
        left = self.conjunction()
        while self.accept("or"):
            left = either(left, self.conjunction(), stop=True)
        return left

    def conjunction(self) -> Expression:
        left = self.comparison()
        while self.accept("and"):
            left = either(left, self.comparison(), stop=False)
        return left

    def comparison(self) -> Expression:
        left = self.sum()
        operator = self.text
        if operator in ("==", "!=", "=~", "!~", "<", ">", "<=", ">="):
            self.take()
            return compare(operator, left, self.sum())
        if operator not in WORDS and operator not in NEGATED and operator != "in~":
            return left
        self.take()
        word = operator.lstrip("!")
        if word == "between":
            self.expect("(")
            low = self.sum()
            self.expect("..")
            high = self.sum()
            self.expect(")")
            above, below = compare(">=", left, low), compare("<=", left, high)
            return either(above, below, stop=False)
        if word in ("in", "in~", "has_any"):
            options = self.options()
            if word == "has_any":
                result: Expression = lambda row: any(  # noqa: E731
                    has_term(text_of(left(row)), text_of(option)) for option in options(row)
                )
            else:
                fold = (lambda v: text_of(v).lower()) if word == "in~" else (lambda v: v)
                result = lambda row: any(  # noqa: E731
                    equals(fold(left(row)), fold(option)) for option in options(row)
                )
        else:
            right, test = self.sum(), TEXT_TESTS[word]
            result = lambda row: test(text_of(left(row)), text_of(right(row)))  # noqa: E731
        return (lambda row: not result(row)) if operator in NEGATED else result

    def options(self) -> Callable[[Row], list[Any]]:
        self.expect("(")
        if self.kind == "name" and (self.text in self.named or self.text in self.tables):
            outer = self.columns
            columns, rows = self.pipeline()
            self.columns = outer
            self.expect(")")
            values = [row[columns[0]] for row in rows]
            return lambda row: values
        found = [self.sum()]
        while self.accept(","):
            found.append(self.sum())
        self.expect(")")

        def flat(row: Row) -> list[Any]:
            result: list[Any] = []
            for option in found:
                value = option(row)
                result += value if isinstance(value, list) else [value]
            return result

        return flat

    def sum(self) -> Expression:
        left = self.product()
        while operator := self.accept("+", "-"):
            left = arithmetic(operator, left, self.product())
        return left

    def product(self) -> Expression:
        left = self.unary()
        while operator := self.accept("*", "/", "%"):
            left = arithmetic(operator, left, self.unary())
        return left

    def unary(self) -> Expression:
        if self.accept("-"):
            value = self.unary()
            return arithmetic("-", lambda row: 0, value)
        value = self.primary()
        while True:
            if self.accept("."):
                key: Any = self.name()
                value = lookup(value, lambda row, key=key: key)
            elif self.accept("["):
                value = lookup(value, self.expression())
                self.expect("]")
            else:
                return value

    def primary(self) -> Expression:
        kind = self.kind
        if self.accept("("):
            inner = self.expression()
            self.expect(")")
            return inner
        if kind not in ("string", "number", "span", "datetime", "name"):
            raise KqlError(f"expected a value but found {self.tokens[self.at][1]!r}")
        text = self.take()
        if kind == "string":
            constant: Any = text[2:-1] if text[0] == "@" else unescape(text[1:-1])
        elif kind == "number":
            constant = float(text) if "." in text else int(text)
        elif kind == "datetime":
            constant = parse_time(text[9:-1].strip().strip("\"'"))
        elif kind == "span":
            number, unit = re.fullmatch(r"([\d.]+)([a-z]+)", text).groups()  # type: ignore[union-attr]
            constant = timedelta(seconds=float(number) * UNITS[unit])
        elif text in ("true", "false"):
            constant = text == "true"
        elif text == "dynamic":
            return self.dynamic_literal()
        elif self.text == "(":
            return self.call(text)
        elif text in self.columns:
            return lambda row: row[text]
        elif text in self.values:
            constant = self.values[text]
        else:
            raise KqlError(f"there is no column named {text!r} here")
        return lambda row: constant

    def dynamic_literal(self) -> Expression:
        self.expect("(")
        self.expect("[")
        items: list[Any] = []
        while not self.accept("]"):
            items.append(self.unary()({}))
            if self.text != "]":
                self.expect(",")
        self.expect(")")
        return lambda row: items

    def call(self, name: str) -> Expression:
        self.expect("(")
        arguments: list[Expression] = []
        while not self.accept(")"):
            arguments.append(self.expression())
            if self.text != ")":
                self.expect(",")
        if name in ("now", "ago") and len(arguments) == (name == "ago"):
            moment = self.now - (arguments[0]({}) if arguments else timedelta())
            return lambda row: moment
        if name == "ingestion_time" and not arguments:
            return ingested
        if name in ("iff", "iif") and len(arguments) == 3:
            name = "case"
        if name == "case" and len(arguments) >= 3 and len(arguments) % 2:
            tests = list(zip(arguments[:-1:2], arguments[1:-1:2], strict=True))
            other = arguments[-1]
            return lambda row: next((v(row) for t, v in tests if t(row) is True), other(row))
        if name == "extract" and len(arguments) == 3:
            pattern, group, source = arguments

            def extract(row: Row) -> str:
                match = re.search(pattern(row), text_of(source(row)))
                return (match.group(group(row)) or "") if match else ""

            return extract
        if name not in FUNCTIONS:
            raise KqlError(f"the function {name!r} is not supported by this tool")
        low, high, function = FUNCTIONS[name]
        if not low <= len(arguments) <= high:
            raise KqlError(f"{name}() has the wrong number of arguments")
        return lambda row: function(*[argument(row) for argument in arguments])


def ingested(row: Row) -> Any:
    if INGESTED not in row:
        raise KqlError("ingestion_time() works only before the columns are changed")
    return row[INGESTED]


def unescape(text: str) -> str:
    return re.sub(r"\\(.)", lambda m: {"n": "\n", "t": "\t"}.get(m[1], m[1]), text)


def either(left: Expression, right: Expression, *, stop: bool) -> Expression:
    """'or' when stop is True, and 'and' when it is False, with nulls as KQL has them."""

    def combine(row: Row) -> bool | None:
        first = left(row)
        if first is stop:
            return stop
        second = right(row)
        if second is stop:
            return stop
        return None if first is None or second is None else not stop

    return combine


def compare(operator: str, left: Expression, right: Expression) -> Expression:
    def test(row: Row) -> bool | None:
        a, b = left(row), right(row)
        if operator in ("=~", "!~"):
            same = text_of(a).lower() == text_of(b).lower()
            return same if operator == "=~" else not same
        if operator == "==":
            return equals(a, b)
        if operator == "!=":
            return negate(equals(a, b))
        if a is None or b is None:
            return None
        try:
            return bool({"<": a < b, ">": a > b, "<=": a <= b, ">=": a >= b}[operator])
        except TypeError as error:
            raise KqlError(f"cannot compare {text_of(a)!r} with {text_of(b)!r}") from error

    return test


def arithmetic(operator: str, left: Expression, right: Expression) -> Expression:
    def calculate(row: Row) -> Any:
        a, b = left(row), right(row)
        if a is None or b is None:
            return None
        try:
            if operator == "+":
                return a + b
            if operator == "-":
                return a - b
            if operator == "*":
                return a * b
            if b == 0:
                return None
            if operator == "%":
                return a % b
            whole = isinstance(a, int) and isinstance(b, int)
            return int(a / b) if whole else a / b  # KQL divides whole numbers to a whole number
        except TypeError as error:
            raise KqlError(f"cannot calculate {text_of(a)!r} {operator} {text_of(b)!r}") from error

    return calculate


def lookup(value: Expression, key: Expression) -> Expression:
    def get(row: Row) -> Any:
        container, name = value(row), key(row)
        if isinstance(container, dict):
            return container.get(name)
        if isinstance(container, list) and isinstance(name, int):
            return container[name] if -len(container) <= name < len(container) else None
        return None

    return get


def unique_values(rows: list[Row], value: Expression) -> list[Any]:
    found: dict[str, Any] = {}
    for row in rows:
        item = value(row)
        if item is not None:
            found.setdefault(text_of(item), item)
    return list(found.values())


def only(rows: list[Row], test: Expression) -> list[Row]:
    return [row for row in rows if test(row) is True]


def numbers(rows: list[Row], value: Expression) -> list[Any]:
    return [item for row in rows if (item := value(row)) is not None]


AGGREGATES: dict[str, Callable[..., Any]] = {
    "count": lambda rows: len(rows),
    "countif": lambda rows, test: len(only(rows, test)),
    "dcount": lambda rows, value: len(unique_values(rows, value)),
    "dcountif": lambda rows, value, test: len(unique_values(only(rows, test), value)),
    "sum": lambda rows, value: sum(numbers(rows, value)),
    "sumif": lambda rows, value, test: sum(numbers(only(rows, test), value)),
    "min": lambda rows, value: min(numbers(rows, value), default=None),
    "max": lambda rows, value: max(numbers(rows, value), default=None),
    "avg": lambda rows, value: sum(items) / len(items) if (items := numbers(rows, value)) else None,
    "make_set": unique_values,
    "make_set_if": lambda rows, value, test: unique_values(only(rows, test), value),
    "make_list": numbers,
}

CONVERT: dict[str, Callable[[Any], Any]] = {
    "string": lambda v: v if isinstance(v, str) else text_of(v),
    "datetime": lambda v: None if v is None else parse_time(v),
    "bool": lambda v: v,
    "int": to_int,
    "long": to_int,
    "real": lambda v: None if v is None else float(v),
    "dynamic": lambda v: v,
}


@functools.cache
def load(folder: Path) -> dict[str, Table]:
    """Read every table that schema.json describes. A missing file is an error."""
    try:
        schema = json.loads((folder / "schema.json").read_text(encoding="utf-8"))
        tables = {}
        for table, types in schema.items():
            rows = []
            lines = (folder / f"{table}.jsonl").read_text(encoding="utf-8").splitlines()
            for number, line in enumerate(lines, start=1):
                if not line.strip():
                    continue
                record = json.loads(line)
                arrived = record.pop(INGESTED, None)
                if unknown := set(record) - set(types):
                    raise KqlError(f"{table} line {number}: not in the schema: {sorted(unknown)}")
                row = {name: CONVERT[kind](record.get(name)) for name, kind in types.items()}
                rows.append({**row, INGESTED: arrived and parse_time(arrived)})
            tables[table] = (list(types), rows)
    except (OSError, KeyError, AttributeError, json.JSONDecodeError) as error:
        raise KqlError(f"cannot read the data in {folder}: {error}") from error
    return tables


def execute(query: str, tables: dict[str, Table], now: datetime) -> Table:
    """Run one query. 'now' replaces the clock, so results do not change with time."""
    try:
        return Parser(query, tables, now).run()
    except KqlError:
        raise
    except (TypeError, AttributeError, ValueError, OverflowError, re.error) as error:
        raise KqlError(f"a value has a type or form that does not fit here: {error}") from error


def show(table: Table) -> str:
    """Lay out a result as text. Control characters in log data are made visible."""
    columns, rows = table

    def cell(value: Any) -> str:
        if isinstance(value, datetime):
            return value.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S")
        if isinstance(value, float):
            return f"{value:g}"
        text = text_of(value)
        return "".join(c if c.isprintable() else ascii(c)[1:-1] for c in text)

    grid = [columns, *[[cell(row[name]) for name in columns] for row in rows]]
    widths = [max(len(line[i]) for line in grid) for i in range(len(columns))]
    grid.insert(1, ["-" * width for width in widths])
    lines = ["  ".join(c.ljust(w) for c, w in zip(line, widths, strict=True)) for line in grid]
    return "\n".join([*[line.rstrip() for line in lines], f"{len(rows)} row(s)"])


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run a KQL query on local JSON files.")
    parser.add_argument("query", type=Path, help="a file with one query")
    parser.add_argument("--data", type=Path, default=Path("data"), help="default: data")
    parser.add_argument("--now", required=True, help="what ago() and now() use, in UTC")
    options = parser.parse_args(arguments)
    try:
        query = options.query.read_text(encoding="utf-8")
        print(show(execute(query, load(options.data), parse_time(options.now))))
    except (KqlError, OSError, UnicodeDecodeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
