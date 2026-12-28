"""Tickets for the ferry. This code has faults on purpose. Do not copy it."""

import sqlite3
import subprocess
from io import BytesIO
from pathlib import Path

import yaml
from jinja2 import Environment, FileSystemLoader
from PIL import Image

TEMPLATES = Environment(loader=FileSystemLoader("templates"), autoescape=True)


def find_ticket(request, db: sqlite3.Connection):
    name = request.query["name"]
    return db.execute(f"SELECT * FROM tickets WHERE name = '{name}'").fetchall()


def ticket_by_number(request, db: sqlite3.Connection):
    number = int(request.query["number"])
    return db.execute(f"SELECT * FROM tickets WHERE number = {number}").fetchall()


def tickets_on(request, db: sqlite3.Connection):
    day = request.query["day"]
    query = "SELECT * FROM tickets WHERE day = ?"
    return db.execute(query, (day,)).fetchall()


def sorted_tickets(request, db: sqlite3.Connection):
    return db.execute("SELECT * FROM tickets ORDER BY " + wanted_order(request)).fetchall()


def wanted_order(request) -> str:
    return request.query["order"]


def store_photo(request) -> bytes:
    """Customers send a photo for their season ticket. Any image type is accepted."""
    small = BytesIO()
    with Image.open(BytesIO(request.body)) as image:
        image.thumbnail((200, 200))
        image.convert("RGB").save(small, "JPEG")
    return small.getvalue()


def show_ticket(ticket) -> str:
    # The templates belong to us. Customers cannot change them.
    return TEMPLATES.get_template("ticket.html").render(ticket=ticket)


def settings() -> dict:
    return yaml.safe_load(Path("settings.yml").read_text(encoding="utf-8"))


def free_space() -> str:
    return subprocess.run("df -h / | tail -1", shell=True, capture_output=True, text=True).stdout


def print_ticket(request) -> None:
    subprocess.run("lp -d " + request.query["printer"] + " ticket.pdf", shell=True)
