"""Render self-contained board and wall pages from the shell and assets."""
from __future__ import annotations

import base64
import hashlib
import json
import re
from pathlib import Path

from .store import write_text_atomic

CSS_TOKEN = "/*__WP_CSS__*/"
SCRIPT_TOKEN = "/*__WP_SCRIPT__*/"
SCRIPT_RE = re.compile(r"<script>(.*?)</script>", re.DOTALL)


def script_safe_json(payload: object) -> str:
    text = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    return (
        text.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def render_html(shell: str, css: str, js: str, payload: object, wall: bool = False) -> str:
    if CSS_TOKEN not in shell or SCRIPT_TOKEN not in shell:
        raise ValueError("web/shell.html is missing the CSS or script token")
    if "</style" in css.lower():
        raise ValueError("app.css contains a closing style tag")
    prefix = "window.WP_WALL = true;\n" if wall else ""
    script = prefix + "window.WP_PAYLOAD = " + script_safe_json(payload) + ";\n" + js
    if "</script" in script.lower():
        raise ValueError("rendered script contains a closing script tag")
    return shell.replace(CSS_TOKEN, css, 1).replace(SCRIPT_TOKEN, script, 1)


def script_hashes(html: str) -> list[str]:
    hashes = []
    for body in SCRIPT_RE.findall(html):
        digest = hashlib.sha256(body.encode("utf-8")).digest()
        hashes.append("sha256-" + base64.b64encode(digest).decode("ascii"))
    return hashes


def render_pages(root: str | Path, board_payload: dict, wall_payload: dict) -> tuple[Path, Path]:
    root = Path(root)
    web = root / "web"
    shell = (web / "shell.html").read_text(encoding="utf-8")
    css = (web / "app.css").read_text(encoding="utf-8")
    js = (web / "app.js").read_text(encoding="utf-8")
    index_html = render_html(shell, css, js, board_payload, wall=False)
    wall_html = render_html(shell, css, js, wall_payload, wall=True)
    index_path = web / "index.html"
    wall_path = web / "wall.html"
    write_text_atomic(index_path, index_html)
    write_text_atomic(wall_path, wall_html)
    return index_path, wall_path


# Backwards-compatible name used by aggregate.build.
write_pages = render_pages
