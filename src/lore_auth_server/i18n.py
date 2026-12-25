"""Texts of the pages and letters in the reader's language. English is in the code, the other
languages in locales/<language>.json, by the English text."""

from __future__ import annotations

import json
from functools import cache
from pathlib import Path

_FOLDER = Path(__file__).with_name("locales")
LANGUAGES = ("en", *sorted(p.stem for p in _FOLDER.glob("*.json")))


@cache
def _texts(lang: str) -> dict[str, str]:
    if lang == "en" or lang not in LANGUAGES:
        return {}
    return json.loads((_FOLDER / f"{lang}.json").read_text(encoding="utf-8"))


def tr(lang: str, text: str, **values) -> str:
    return _texts(lang).get(text, text).format(**values) if values else _texts(lang).get(text, text)


def language(accept: str | None) -> str:
    """The known language a browser prefers (Accept-Language), else English."""
    wanted: list[tuple[float, int, str]] = []
    for i, part in enumerate((accept or "").split(",")[:20]):
        name, _, weight = part.strip().partition(";")
        try:
            q = float(weight.strip().removeprefix("q=")) if weight else 1.0
        except ValueError:
            q = 0.0
        wanted.append((-q, i, name.split("-")[0].lower()))
    return next((name for q, _, name in sorted(wanted) if name in LANGUAGES and q < 0), "en")
