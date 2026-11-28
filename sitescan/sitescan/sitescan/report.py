"""Render scan results as HTML (shared by the website and the command line)."""
from __future__ import annotations

import re
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape
from markupsafe import Markup, escape

from .scanner import CATEGORY_CAP, CRITICAL_CEILING, ScanResult

TEMPLATES = Path(__file__).parent / "templates"


def codeify(text: str) -> Markup:
    """Escape text, then turn `backticks` into <code> tags."""
    safe = str(escape(text))
    return Markup(re.sub(r"`([^`]+)`", r"<code>\1</code>", safe))


def register_filters(env: Environment) -> None:
    env.filters["codeify"] = codeify


def template_context(result: ScanResult, **extra) -> dict:
    return {"r": result, "cap": CATEGORY_CAP, "ceiling": CRITICAL_CEILING, **extra}


def render_standalone(result: ScanResult) -> str:
    env = Environment(loader=FileSystemLoader(TEMPLATES), autoescape=select_autoescape(["html"]))
    register_filters(env)
    return env.get_template("result.html").render(**template_context(result, standalone=True, home_url="#"))
