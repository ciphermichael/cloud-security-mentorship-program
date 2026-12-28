"""Check a threat model for gaps. It cannot tell you whether your ideas are good.

    python check_model.py booking/model.json
    python check_model.py booking/model.json --draw

--draw prints a diagram in the language Mermaid, with one box for each zone.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

STRIDE = {
    "spoofing", "tampering", "repudiation", "information disclosure", "denial of service",
    "elevation of privilege",
}  # fmt: skip
OUTSIDE = {"person", "external"}
KINDS = OUTSIDE | {"program", "store"}
ANSWERS = {"reduce", "accept", "avoid", "transfer"}
Model = dict[str, Any]


def fingerprint(folder: str, text: str) -> str:
    return hashlib.sha256(f"week-19|{folder}|{text}".encode()).hexdigest()[:16]


def crossing(model: Model) -> list[dict[str, Any]]:
    zone = {item["id"]: item["zone"] for item in model["elements"]}
    return [flow for flow in model["flows"] if zone[flow["from"]] != zone[flow["to"]]]


def risk(threat: dict[str, Any]) -> int:
    return threat["likelihood"] * threat["impact"]


def names_fit(model: Model, known: dict[str, int]) -> list[str]:
    names = [item["id"] for item in model["elements"]]
    places = set(names) | {flow["id"] for flow in model["flows"]}
    found = [f"{name} is there twice" for name in sorted(set(names)) if names.count(name) > 1]
    found += [
        f"{i['id']} has the unknown kind {i['kind']}"
        for i in model["elements"]
        if i["kind"] not in KINDS
    ]
    for flow in model["flows"]:
        found += [f"{flow['id']} names {flow[x]}" for x in ("from", "to") if flow[x] not in names]
    return found + [f"{t['id']} is at {t['at']}" for t in model["threats"] if t["at"] not in places]


def all_flows(model: Model, known: dict[str, int]) -> list[str]:
    mine = {fingerprint(model["system"], f"{f['from']}>{f['to']}") for f in model["flows"]}
    missing = sorted({paragraph for text, paragraph in known.items() if text not in mine})
    return [f"read paragraph {number} again" for number in missing]


def zones(model: Model, known: dict[str, int]) -> list[str]:
    inside = {item["zone"] for item in model["elements"] if item["kind"] not in OUTSIDE}
    outside = {item["zone"] for item in model["elements"] if item["kind"] in OUTSIDE}
    found = [
        f"zone {zone} holds strangers and your own programs" for zone in sorted(inside & outside)
    ]
    return found + (["your own side is only one zone"] if len(inside) < 2 else [])


def flows_known(model: Model, known: dict[str, int]) -> list[str]:
    fields = ("data", "proof")
    return [f"{f['id']}: '{x}' is empty" for f in model["flows"] for x in fields if not f.get(x)]


def boundaries(model: Model, known: dict[str, int]) -> list[str]:
    seen = {threat["at"] for threat in model["threats"]}
    return [
        f"nothing about {f['id']}, {f['from']} to {f['to']}"
        for f in crossing(model)
        if f["id"] not in seen
    ]


def stores(model: Model, known: dict[str, int]) -> list[str]:
    seen = {threat["at"] for threat in model["threats"]}
    return [
        f"nothing about {i['id']}"
        for i in model["elements"]
        if i["kind"] == "store" and i["id"] not in seen
    ]


def stride(model: Model, known: dict[str, int]) -> list[str]:
    used = {threat["stride"] for threat in model["threats"]}
    found = [f"'{word}' is not one of the six words" for word in sorted(used - STRIDE)]
    return found + [f"nobody asked about {word}" for word in sorted(STRIDE - used)]


def sentences(model: Model, known: dict[str, int]) -> list[str]:
    return [
        f"{t['id']} is too short: who does what, and what is the harm?"
        for t in model["threats"]
        if len(t["text"]) < 50
    ]


def ranking(model: Model, known: dict[str, int]) -> list[str]:
    values = [t[x] for t in model["threats"] for x in ("likelihood", "impact")]
    if any(value not in (1, 2, 3) for value in values):
        return ["use 1, 2 or 3"]
    return (
        []
        if len({risk(t) for t in model["threats"]}) > 2
        else ["nearly everything has the same risk"]
    )


def answers(model: Model, known: dict[str, int]) -> list[str]:
    found = []
    for threat in model["threats"]:
        name = threat["id"]
        if threat["answer"] not in ANSWERS:
            found.append(f"{name}: '{threat['answer']}' is not an answer")
        elif not threat["owner"]:
            found.append(f"{name} has no owner")
        elif threat["answer"] == "accept":
            if risk(threat) >= 6:
                found.append(f"{name} is too large to accept")
            elif not threat.get("why"):
                found.append(f"{name} is accepted without a reason")
        elif len(threat.get("control", "")) < 20 or len(threat.get("test", "")) < 20:
            found.append(f"{name} needs a control, and a test that can fail")
    return found


CHECKS: list[tuple[str, Callable[[Model, dict[str, int]], list[str]]]] = [
    ("the names fit together", names_fit),
    ("every flow of the description is there", all_flows),
    ("strangers have their own zones", zones),
    ("each flow says what it carries and how the sender proves who they are", flows_known),
    ("each flow across a boundary has a threat", boundaries),
    ("each store has a threat", stores),
    ("all six questions were asked", stride),
    ("each threat is a full sentence", sentences),
    ("the risks differ", ranking),
    ("each threat has an answer, an owner and a test", answers),
]


def draw(model: Model) -> None:
    print("flowchart LR")
    shapes = {"person": "([{}])", "external": "[/{}/]", "program": "[{}]", "store": "[({})]"}
    for zone in dict.fromkeys(item["zone"] for item in model["elements"]):
        print(f'  subgraph "{zone}"')
        for item in model["elements"]:
            if item["zone"] == zone:
                print(f"    {item['id']}{shapes[item['kind']].format(item['id'])}")
        print("  end")
    outside = {flow["id"] for flow in crossing(model)}
    for flow in model["flows"]:
        arrow = "==>" if flow["id"] in outside else "-->"
        print(f"  {flow['from']} {arrow}|{flow['id']}| {flow['to']}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Check a threat model for gaps.")
    parser.add_argument("model", type=Path)
    parser.add_argument("--draw", action="store_true", help="print a diagram, and stop")
    options = parser.parse_args()
    try:
        model = json.loads(options.model.read_text(encoding="utf-8"))
        path = Path(__file__).resolve().parent / model["system"] / "flows.json"
        known = json.loads(path.read_text(encoding="utf-8"))
        if options.draw:
            draw(model)
            return 0
        passed = 0
        for name, check in CHECKS:
            problems = check(model, known)
            passed += not problems
            more = f" (and {len(problems) - 3} more)" if len(problems) > 3 else ""
            note = f": {'; '.join(problems[:3])}{more}" if problems else ""
            print(f"{'GAP' if problems else 'ok '} {name}{note}")
    except KeyError as error:
        print(f"error: {error} is missing or unknown in the model", file=sys.stderr)
        return 2
    except (OSError, ValueError, TypeError, AttributeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    print(f"{passed} of {len(CHECKS)} checks pass.")
    return 0 if passed == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
