"""NATO Admiralty two-axis source grading for Watchpost sources.

Sources are graded with a reliability letter A to F and an information
credibility digit 1 to 6. Grades live in ``feeds/admiralty.csv`` and are never
written into the event schema. A source without an explicit row is ungraded and
resolves to F6 (reliability cannot be judged, credibility cannot be judged).
"""

from __future__ import annotations

import csv
import re
from dataclasses import dataclass
from pathlib import Path

from .schema import clean_text

RELIABILITIES = ("A", "B", "C", "D", "E", "F")
CREDIBILITIES = ("1", "2", "3", "4", "5", "6")
DEFAULT_RELIABILITY = "F"
DEFAULT_CREDIBILITY = "6"
CSV_HEADER = ("collector", "source", "reliability", "credibility", "note")
MAX_GRADE_ROWS = 512
_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")


class AdmiraltyError(ValueError):
    """Raised when the Admiralty grade mapping file is malformed."""


@dataclass(frozen=True)
class Grade:
    reliability: str = DEFAULT_RELIABILITY
    credibility: str = DEFAULT_CREDIBILITY
    note: str = ""
    graded: bool = False

    @property
    def label(self) -> str:
        return f"{self.reliability}{self.credibility}"

    def to_dict(self) -> dict:
        return {
            "label": self.label,
            "reliability": self.reliability,
            "credibility": self.credibility,
            "graded": self.graded,
            "note": self.note,
        }


UNGRADED = Grade()


@dataclass(frozen=True)
class GradeRow:
    collector: str
    source: str
    grade: Grade


class GradeTable:
    """Lookup table for explicit source grades with F6 as the default."""

    def __init__(self, rows=()):
        self._rows = tuple(rows)
        self._by_key = {(row.collector, row.source): row.grade for row in self._rows}

    def __len__(self) -> int:
        return len(self._rows)

    @property
    def rows(self) -> tuple:
        return self._rows

    def lookup(self, collector: str | None, source: str | None) -> Grade:
        """Resolve a grade: exact, source-only, collector-wide, then global wildcard."""
        c = collector if isinstance(collector, str) and collector else "*"
        s = source if isinstance(source, str) else ""
        for key in ((c, s), ("*", s), (c, "*"), ("*", "*")):
            found = self._by_key.get(key)
            if found is not None:
                return found
        return UNGRADED


def _csv_fields(line: str, filename: str, lineno: int) -> list:
    try:
        rows = list(csv.reader([line]))
    except csv.Error:
        raise AdmiraltyError(f"{filename}:{lineno}: malformed CSV row") from None
    if not rows:
        return []
    return rows[0]


def _valid_token(value: str) -> bool:
    return value == "*" or bool(_TOKEN_RE.fullmatch(value))


def parse_admiralty_csv(text: str, filename: str = "feeds/admiralty.csv") -> GradeTable:
    """Parse a grade mapping CSV with header collector,source,reliability,credibility,note."""
    if text.startswith("\ufeff"):
        text = text[1:]
    content = [
        (lineno, line)
        for lineno, line in enumerate(text.splitlines(), 1)
        if line.strip() and not line.lstrip().startswith("#")
    ]
    if not content:
        return GradeTable(())
    header_lineno, header_line = content[0]
    header = tuple(field.strip() for field in _csv_fields(header_line, filename, header_lineno))
    if header != CSV_HEADER:
        raise AdmiraltyError(
            f"{filename}:{header_lineno}: header must be collector,source,reliability,credibility,note"
        )
    rows = []
    seen: dict[tuple[str, str], int] = {}
    for lineno, line in content[1:]:
        fields = _csv_fields(line, filename, lineno)
        if len(fields) != len(CSV_HEADER):
            raise AdmiraltyError(
                f"{filename}:{lineno}: expected {len(CSV_HEADER)} fields, got {len(fields)}"
            )
        collector, source, reliability, credibility, note = (
            field.strip() for field in fields
        )
        if not _valid_token(collector):
            raise AdmiraltyError(f"{filename}:{lineno}: invalid collector")
        if not _valid_token(source):
            raise AdmiraltyError(f"{filename}:{lineno}: invalid source")
        rel = reliability.upper()
        if rel not in RELIABILITIES:
            raise AdmiraltyError(f"{filename}:{lineno}: reliability must be A-F")
        if credibility not in CREDIBILITIES:
            raise AdmiraltyError(f"{filename}:{lineno}: credibility must be 1-6")
        if len(seen) >= MAX_GRADE_ROWS:
            raise AdmiraltyError(f"{filename}:{lineno}: at most {MAX_GRADE_ROWS} grade rows")
        key = (collector, source)
        if key in seen:
            raise AdmiraltyError(
                f"{filename}:{lineno}: duplicate grade row for {collector}/{source} "
                f"(first at line {seen[key]})"
            )
        seen[key] = lineno
        rows.append(
            GradeRow(
                collector=collector,
                source=source,
                grade=Grade(
                    reliability=rel,
                    credibility=credibility,
                    note=clean_text(note, 200),
                    graded=True,
                ),
            )
        )
    return GradeTable(rows)


def load_admiralty(root, rel: str = "feeds/admiralty.csv") -> GradeTable:
    """Load the grade mapping for a root. A missing file means every source is F6."""
    path = Path(root) / rel
    try:
        text = path.read_text(encoding="utf-8-sig")
    except FileNotFoundError:
        return GradeTable(())
    except UnicodeDecodeError:
        raise AdmiraltyError(f"{rel}: not valid UTF-8") from None
    except OSError:
        raise AdmiraltyError(f"{rel}: cannot read grade file") from None
    return parse_admiralty_csv(text, filename=rel)


__all__ = [
    "AdmiraltyError",
    "Grade",
    "GradeRow",
    "GradeTable",
    "UNGRADED",
    "RELIABILITIES",
    "CREDIBILITIES",
    "CSV_HEADER",
    "parse_admiralty_csv",
    "load_admiralty",
]
