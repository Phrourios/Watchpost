"""One-command guided demo: synthetic board, printed tour and loopback server."""
from __future__ import annotations

import importlib.util
import json
import os
import secrets
import shutil
import sys
from datetime import datetime
from pathlib import Path

from .aggregate import build, iso, parse_now

WEB_FILES = ("shell.html", "app.css", "app.js")
DEFAULT_DEMO_DIR = ".watchpost-demo"
DEMO_USER = "demo"


def _count(board: dict, *path: str) -> int:
    """Read a nested count from the board; any shape problem reads as 0."""
    node = board
    for key in path:
        if not isinstance(node, dict):
            return 0
        node = node.get(key)
    try:
        return int(node)
    except (TypeError, ValueError):
        return 0


def _list(board: dict, *path: str) -> list:
    node = board
    for key in path:
        if not isinstance(node, dict):
            return []
        node = node.get(key)
    return node if isinstance(node, list) else []


def _num(value) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def tour_text(board: dict) -> str:
    """Plain-text guided tour derived from the built board; never invented."""
    if not isinstance(board, dict):
        board = {}
    lines = [
        "WATCHPOST DEMO - 5-MINUTE TOUR",
        "",
        "Synthetic offline demo data: demo feeds, assets and exposure snapshots.",
        "Nothing here touched the network. Every number below is read from this",
        "board itself, never invented.",
        "",
        "1. HITS (view 10): events that match your assets.",
    ]
    hits = _count(board, "hit_summary", "total")
    if hits:
        lines.append(
            f"   This board: {hits} hits, {_count(board, 'hit_summary', 'kev')} KEV,"
            f" {_count(board, 'hit_summary', 'matched_assets')} matched assets,"
            f" {_count(board, 'hit_summary', 'critical_assets')} critical assets.")
        top_list = _list(board, "hits")
        if top_list and isinstance(top_list[0], dict):
            hit = top_list[0]
            title = str(hit.get("title") or hit.get("headline") or "")
            if title:
                suffix = "" if (hit.get("is_kev") or "KEV" in title) else "."
                lines.append(f'   Top hit: "{title}"{suffix}')
            blast = hit.get("blast_radius") if isinstance(hit.get("blast_radius"), dict) else {}
            assets = [str(row.get("asset_id")) for row in hit.get("matches") or []
                      if isinstance(row, dict) and row.get("asset_id")]
            if assets:
                lines.append(
                    f"   It matches {', '.join(assets)}; blast radius reaches"
                    f" {_num(blast.get('affected_count'))} assets,"
                    f" {_num(blast.get('critical_affected'))} critical.")
    else:
        lines.append("   No hits in this build yet.")
    lines += [
        "",
        "2. OPSEC (view 11): how your own exposure changed since the last snapshot.",
        f"   New CT certificates: {_count(board, 'exposure_summary', 'new_ct')},"
        f" DNS changes: {_count(board, 'exposure_summary', 'dns_changes')},"
        f" header findings: {_count(board, 'exposure_summary', 'findings')}.",
        f"   Certificates: {_count(board, 'exposure_summary', 'certs_expiring')} expiring,"
        f" {_count(board, 'exposure_summary', 'certs_expired')} expired.",
        "   Observed signals only: no risk score, no accuracy claim.",
        "",
        "3. VERIFY (view 12) and ENRICH (view 13): your targets and your CVEs.",
        f"   Verify: {_count(board, 'verify_summary', 'targets')} declared targets,"
        f" {_count(board, 'verify_summary', 'changes')} changes and"
        f" {_count(board, 'verify_summary', 'findings')} findings in the newest run.",
        f"   Enrich: {_count(board, 'enrich_summary', 'tracked')} of"
        f" {_count(board, 'enrich_summary', 'cves')} CVEs cached,"
        f" {_count(board, 'enrich_summary', 'with_exploits')} with a known exploit.",
        "   Verify probes declared targets only; EPSS is a probability, not a score.",
        "",
        "4. ASSETS (view 9) and CONSEQUENCE (view 14): what one event costs.",
        f"   {_count(board, 'asset_summary', 'total')} assets,"
        f" {_count(board, 'asset_summary', 'correlations')} correlations,"
        f" {len(_list(board, 'asset_summary', 'spofs'))} single points of failure.",
    ]
    paths = _count(board, 'attack_summary', 'paths')
    incidents = _count(board, 'incident_summary', 'count')
    scenarios = _count(board, 'scenario_summary', 'count')
    lines.append(
        f"   {paths} attack paths, {incidents} compound"
        f" {'incident' if incidents == 1 else 'incidents'},"
        f" {scenarios} What-If scenarios.")
    lines += [
        "",
        "5. ENGAGEMENTS (view 17): authorized exercises, scored honestly.",
    ]
    ttp_uses = _count(board, "engagement_summary", "ttp_uses")
    if ttp_uses:
        missed = _count(board, "engagement_summary", "missed")
        operations = _count(board, "engagement_summary", "operations")
        word = "operation" if operations == 1 else "operations"
        if missed:
            lines.append(
                f"   Would have missed {missed} of {ttp_uses} TTP uses"
                f" across {operations} {word}.")
        else:
            lines.append(f"   Covered all {ttp_uses} TTP uses across {operations} {word}.")
        lines.append("   Coverage counts correlated events; it is not an accuracy claim.")
    else:
        lines.append("   No engagement journal entries yet.")
    lines += [
        "",
        "6. MEMORY (view 15), BACKTEST (view 16), FEDERATION (view 18): learning over time.",
        f"   {_count(board, 'memory_summary', 'predictions')} predictions,"
        f" {_count(board, 'memory_summary', 'outcomes')} recorded outcomes,"
        f" {_count(board, 'backtest_summary', 'compared')} comparisons backtested.",
    ]
    bundles = _count(board, 'federation', 'count')
    lines.append(
        f"   {bundles} federated bundle{'s' if bundles != 1 else ''}"
        " in the quarantine inbox.")
    lines += [
        "",
        "7. CLI: the board answers from the terminal too.",
        '   ./bin/watchpost query "kev openssl"',
        "   ./bin/watchpost asset edge-gw-01 --blast",
        "   python3 tools/notify.py --root <demo> --dry-run",
        "   python3 tools/exposure.py status --root <demo>",
        "",
        "Number keys 1 to 9 jump to the first nine views; click the rest.",
        "All demo data is synthetic and stays under the demo directory.",
    ]
    return "\n".join(lines) + "\n"


def _load_demo_data(source_root: Path):
    """Import tools/demo_data.py from source_root without touching it."""
    if str(source_root) not in sys.path:
        sys.path.insert(0, str(source_root))
    path = source_root / "tools" / "demo_data.py"
    spec = importlib.util.spec_from_file_location("watchpost_demo_data", path)
    if spec is None or spec.loader is None:
        raise OSError(f"demo data tool missing: {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def prepare_demo(source_root, demo_root, now: datetime) -> dict:
    """Build a fresh synthetic board under demo_root; source stays untouched.

    Copies the web shell, seeds the demo data with ``demo_data.generate`` and
    builds the board. Re-running over an existing demo_root refreshes the
    generated files; nothing is written into source_root. Returns the board.
    """
    source_root = Path(source_root)
    demo_root = Path(demo_root)
    # Refuse to build on top of the repository itself: demo_root == source_root
    # would copy the web shell onto itself and overwrite repo feeds and data.
    if demo_root.resolve() == source_root.resolve():
        raise ValueError(
            "demo directory must not be the repository root; use --demo-dir "
            "or the default .watchpost-demo")
    demo_root.mkdir(parents=True, exist_ok=True)
    web_dst = demo_root / "web"
    web_dst.mkdir(parents=True, exist_ok=True)
    for name in WEB_FILES:
        src = source_root / "web" / name
        if src.exists():
            shutil.copyfile(src, web_dst / name)
    demo_data = _load_demo_data(source_root)
    demo_data.generate(demo_root, now, seed=1)
    build(demo_root, now=iso(now))
    return json.loads((demo_root / "data" / "board.json").read_text(encoding="utf-8"))


def write_demo_creds(demo_root) -> tuple[str, str, Path]:
    """Write <demo_root>/demo.creds (mode 600) and return (user, password, path)."""
    password = secrets.token_urlsafe(12)
    path = Path(demo_root) / "demo.creds"
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(f"{DEMO_USER}:{password}\n")
    path.chmod(0o600)
    return DEMO_USER, password, path


def run_demo(source_root, demo_root=None, now=None, serve=True, port=8470) -> int:
    """One command: build the demo board, print the tour, optionally serve it."""
    source_root = Path(source_root)
    demo_root = Path(demo_root) if demo_root else source_root / DEFAULT_DEMO_DIR
    now_dt = parse_now(iso(now)) if isinstance(now, datetime) else parse_now(now)
    board = prepare_demo(source_root, demo_root, now_dt)
    print(tour_text(board), flush=True)
    _user, password, creds_path = write_demo_creds(demo_root)
    if not serve:
        print(f"demo data: {demo_root}", flush=True)
        print(f"demo credentials: {creds_path} (mode 600, user {DEMO_USER})", flush=True)
        print(f"serve later: WATCHPOST_CREDS={creds_path} python3 server.py --root {demo_root}",
              flush=True)
        return 0
    from .httpd import create_server
    try:
        server = create_server(demo_root, port=port, creds_path=creds_path, env={})
    except OSError:
        print(f"board: error: demo port {port} is in use; try --port 0",
              file=sys.stderr, flush=True)
        return 1
    host, bound_port = server.server_address[:2]
    print(f"watchpost demo serving http://{host}:{bound_port}", flush=True)
    print(f"demo login: {DEMO_USER} / {password}", flush=True)
    print("press Ctrl-C to stop", flush=True)
    print(f"demo data: {demo_root}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0