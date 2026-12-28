"""Letters to patients of the clinics. This code has faults on purpose. Do not copy it."""

from pathlib import Path
from urllib.parse import urlparse

import requests
import yaml
from jinja2 import Environment
from jinja2.sandbox import SandboxedEnvironment

LETTERS = Path("/srv/letters")
PARTNERS = {"https://lab.example", "https://pharmacy.example"}


def read_letter(request) -> bytes:
    return (LETTERS / request.query["file"]).read_bytes()


def read_letter_of_day(request) -> str:
    day = request.query["day"]
    with open(f"/srv/letters/{day}/index.txt", encoding="utf-8") as file:
        return file.read()


def read_letter_by_number(request) -> bytes:
    return (LETTERS / f"{int(request.query['number'])}.pdf").read_bytes()


def read_logo() -> bytes:
    return (LETTERS / "logo.png").read_bytes()


def read_attachment(request) -> bytes:
    return (LETTERS / wanted_file(request)).read_bytes()


def wanted_file(request) -> str:
    return request.query["file"]


def ask_partner(request) -> bytes:
    """The address of the partner comes from the browser of the employee."""
    return requests.get(request.query["url"], timeout=5).content


def ask_known_partner(request) -> bytes:
    url = urlparse(request.query["url"])
    if f"{url.scheme}://{url.netloc}" not in PARTNERS:
        raise ValueError("this partner is not known")
    return requests.get(url.geturl(), timeout=5).content


def write_letter(request, patient: dict) -> str:
    """Each clinic writes its own template, in a form on the website."""
    return SandboxedEnvironment().from_string(request.body.decode()).render(patient=patient)


def write_reminder(patient: dict) -> str:
    template = Environment(autoescape=True).from_string("Dear {{ patient.name }}")
    return template.render(patient=patient)


def import_settings(request) -> dict:
    """A clinic can upload its settings as a YAML file."""
    return yaml.load(request.body, Loader=yaml.FullLoader)
