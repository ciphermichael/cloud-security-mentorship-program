"""Behaviour of the KQL subset. Expected results follow Microsoft's documentation."""

import json
import re
from datetime import UTC, datetime, timedelta

import pytest

from academy_common import kql

NOW = datetime(2026, 12, 7, 12, 0, tzinfo=UTC)


def at(minutes):
    return NOW - timedelta(minutes=minutes)


COLUMNS = ["Time", "User", "Code", "Size", "Info"]
RAW = [
    (at(5), "ana", "0", 5, {"os": "mac", "tags": ["a", "b"]}),
    (at(20), "ana", "50126", None, {}),
    (at(50), "Ben", "50126", 7, None),
    (at(130), "cy@x.example", "0", 2, {"os": "win"}),
]
TABLES = {
    "T": (COLUMNS, [dict(zip(COLUMNS, row, strict=True)) for row in RAW]),
    "Vip": (["User", "Team"], [{"User": "ana", "Team": "it"}, {"User": "ana", "Team": "hr"}]),
}


def run(query):
    columns, rows = kql.execute(query, TABLES, NOW)
    return [tuple(row[name] for name in columns) for row in rows]


def values(query):
    return [row[0] for row in run(query + " | project User")]


@pytest.mark.parametrize(
    ("test", "users"),
    [
        ('Code == "0"', ["ana", "cy@x.example"]),
        ('User == "ben"', []),
        ('User =~ "ben"', ["Ben"]),
        ('User in ("ana", "Ben")', ["ana", "ana", "Ben"]),
        ('User in~ ("BEN")', ["Ben"]),
        ('User !in ("ana")', ["Ben", "cy@x.example"]),
        ("Time > ago(1h)", ["ana", "ana", "Ben"]),
        ("Time between (ago(1h) .. ago(10m))", ["ana", "Ben"]),
        ("Time < datetime(2026-12-07T10:00:00Z)", ["cy@x.example"]),
        ('User has "x"', ["cy@x.example"]),
        ('User has "exam"', []),
        ('User contains "EXAM"', ["cy@x.example"]),
        ('User startswith "A" or User endswith "EXAMPLE"', ["ana", "ana", "cy@x.example"]),
        ('User has_any ("ben", "cy")', ["Ben", "cy@x.example"]),
        ('Info.os == "mac"', ["ana"]),
        ('Info["tags"][1] == "b"', ["ana"]),
        ("isempty(Info.os)", ["ana", "Ben"]),
        ("not(isnull(Size)) and Size * 2 >= 10", ["ana", "Ben"]),
        ('extract(@"@([a-z]+)", 1, User) == "x"', ["cy@x.example"]),
        ("hourofday(Time) == 9", ["cy@x.example"]),
        ('Code == "0" or Code == "50126" and User == "Ben"', ["ana", "Ben", "cy@x.example"]),
    ],
)
def test_where(test, users):
    assert values(f"T | where {test}") == users


def test_nulls_follow_the_documented_rules():
    # learn.microsoft.com/en-us/kusto/query/scalar-data-types/null-values
    assert values("T | where Size != 5") == ["ana", "Ben", "cy@x.example"]
    assert values("T | where Size > 3") == ["ana", "Ben"]
    assert values("T | where Size > 3 or isnull(Size)") == ["ana", "ana", "Ben"]
    assert values("T | where not(Size > 3)") == ["cy@x.example"]


def test_summarize():
    assert run('T | summarize count(), Bad = countif(Code != "0") by User') == [
        ("ana", 2, 1),
        ("Ben", 1, 1),
        ("cy@x.example", 1, 0),
    ]
    assert run("T | summarize sum(Size), avg(Size), min(Size), max(Size), dcount(User)") == [
        (14, 14 / 3, 2, 7, 3)
    ]
    assert run("T | where false | summarize count()") == [(0,)]
    assert run("T | where false | summarize count() by User") == []


def test_summarize_by_bin_keeps_the_column_name():
    columns, rows = kql.execute("T | summarize n = count() by bin(Time, 1h)", TABLES, NOW)
    assert columns == ["Time", "n"]
    assert [(row["Time"].hour, row["n"]) for row in rows] == [(11, 3), (9, 1)]


def test_arg_max_and_sets():
    assert run("T | summarize arg_max(Time, Code) by User | project User, Code")[0] == ("ana", "0")
    assert run("T | summarize make_set(Code), make_set_if(User, Size > 3)") == [
        (["0", "50126"], ["ana", "Ben"])
    ]


def test_joins():
    right = "(Vip) on User"
    assert run(f"T | join kind=inner {right} | project User, Team, Code") == [
        ("ana", "it", "0"),
        ("ana", "hr", "0"),
        ("ana", "it", "50126"),
        ("ana", "hr", "50126"),
    ]
    assert values(f"T | join kind=leftanti {right}") == ["Ben", "cy@x.example"]
    assert values(f"T | join kind=leftsemi {right}") == ["ana", "ana"]
    assert len(run(f"T | join kind=leftouter {right}")) == 6
    columns, _ = kql.execute(f"T | join kind=inner {right}", TABLES, NOW)
    assert "User1" in columns
    assert values("T | join kind=leftsemi Vip on User") == ["ana", "ana"]
    assert run("T | join kind=inner (Vip) on $left.User == $right.User | count") == [(4,)]


def test_other_operators():
    assert run("T | top 1 by Size | project User") == [("Ben",)]
    assert run("T | sort by Size asc | project Size") == [(None,), (2,), (5,), (7,)]
    assert run("T | distinct User | count") == [(3,)]
    assert run("T | take 1 | project-away Info, Time, Size") == [("ana", "0")]
    assert run('T | take 1 | extend x = iff(Size > 3, "big", "small") | project x') == [("big",)]
    assert run(
        "T | take 1 | project a = 7 / 2, b = 7 / 2.0, c = datetime_diff('hour', now(), Time)"
    )
    assert run("T | take 1 | project a = 7 / 2, b = 7 / 2.0") == [(3, 3.5)]


def test_let_and_subquery():
    query = """
    // Comments are ignored
    let Window = 1h;
    let Known = Vip | distinct User;
    T | where Time > ago(Window) and User !in (Known) | project User;
    """
    assert run(query) == [("Ben",)]


@pytest.mark.parametrize(
    ("query", "message"),
    [
        ("Nothing | count", "no table named 'Nothing'"),
        ("T | where Usr == 'x'", "no column named 'Usr'"),
        ("T | wher User == 'x'", "'wher' is not supported"),
        ("T | mv-expand Info", "is not supported"),
        ("T | join (Vip) on User", "write the kind of join"),
        ("T | where Code == 0", "types differ"),
        ("T | where Size > 'a'", "cannot compare"),
        ("T | summarize percentile(Size, 95)", "not supported here"),
        ("T | extend x = strange(User)", "'strange' is not supported"),
        ("T | where User == 'x", "cannot read"),
        ("T | project User User", "expected '|'"),
        ("T | where", "end of the query"),
        ("T | project User | where Code == '0'", "no column named 'Code'"),
        ("T | extend x = tostring(Size > 3)", "does not turn true or false into text"),
        ("T | where Time > datetime(yesterday)", "not a date and time"),
        ("T | summarize sum(Info)", "type or form"),
        ("T | extend User + 'x'", "give each calculated column a name"),
        ("", "expected a name"),
    ],
)
def test_what_is_not_supported_is_an_error(query, message):
    with pytest.raises(kql.KqlError, match=re.escape(message)):
        run(query)


@pytest.fixture
def data(tmp_path):
    (tmp_path / "schema.json").write_text(json.dumps({"L": {"T": "datetime", "S": "string"}}))
    (tmp_path / "L.jsonl").write_text('{"T": "2026-12-07T11:00:00Z", "S": "a\\u001b[2Jb"}\n{}\n')
    (tmp_path / "q.kql").write_text("L | where T > ago(2h)")
    return tmp_path


def command(data):
    now = "2026-12-07T12:00:00Z"
    return kql.main([str(data / "q.kql"), "--data", str(data), "--now", now])


def test_command_makes_control_characters_visible(data, capsys):
    assert command(data) == 0
    output = capsys.readouterr().out
    assert "a\\x1b[2Jb" in output
    assert output.endswith("1 row(s)\n")


def test_a_missing_column_in_the_data_is_empty(data):
    tables = kql.load(data)
    assert kql.execute("L | where isempty(S) and isnull(T) | count", tables, NOW)[1] == [
        {"Count": 1}
    ]


@pytest.mark.parametrize("content", [None, "{", '{"Other": 1}', '{"T": "monday"}'])
def test_bad_data_is_an_error_and_not_an_empty_result(data, capsys, content):
    if content is None:
        (data / "L.jsonl").unlink()
    else:
        (data / "L.jsonl").write_text(content)
    assert command(data) == 2
    assert "error:" in capsys.readouterr().err


def test_ingestion_time(data):
    (data / "L.jsonl").write_text(
        '{"T": "2026-12-07T11:00:00Z", "_IngestionTime": "2026-12-07T11:30:00Z", "S": "late"}'
    )
    tables = kql.load(data)
    late = "L | where ingestion_time() - T > 20m"
    columns, rows = kql.execute(late, tables, NOW)
    assert columns == ["T", "S"]
    assert len(rows) == 1
    with pytest.raises(kql.KqlError, match="before the columns are changed"):
        kql.execute("L | project S | where ingestion_time() > ago(1h)", tables, NOW)
