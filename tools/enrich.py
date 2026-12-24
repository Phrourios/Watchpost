#!/usr/bin/env python3
"""Watchpost enrich CLI: EPSS, Exploit-DB and optional API providers."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from watchpost.enrich import (  # noqa: E402
    EnrichError,
    build_exploit_index,
    collect_cves,
    enrich_report,
    enrich_run,
    import_bulk_epss,
)
from watchpost.providers import (  # noqa: E402
    PROVIDERS,
    provider_status,
    providers_report,
    run_providers,
    subjects_from_config,
)

MAX_PRINT_ROWS = 20


def _print_json(document: object) -> None:
    print(json.dumps(document, indent=2, sort_keys=True))


def _print_enrich(report: dict) -> None:
    summary = report.get("summary") or {}
    print("enrich status")
    print(f"cves tracked: {summary.get('tracked', 0)} of {summary.get('cves', 0)} in store")
    print(f"with EPSS: {summary.get('with_epss', 0)}  with exploits: "
          f"{summary.get('with_exploits', 0)}  stale EPSS: {summary.get('stale_epss', 0)}")
    print(f"EPSS model: {report.get('epss_model_version') or 'none'} "
          f"score date: {report.get('epss_score_date') or 'none'}")
    print(f"exploit index: {report.get('index_built_at') or 'not built'}"
          f"{' (stale)' if report.get('index_stale') else ''}")
    entries = report.get("entries") or []
    print(f"entries: {len(entries)}")
    for entry in entries[:MAX_PRINT_ROWS]:
        epss = entry.get("epss")
        exploits = entry.get("exploits") or {}
        epss_text = (f"epss={epss['score']:.4f} p{epss['percentile'] * 100:.1f}"
                     if epss else "epss=-")
        print(f"  {entry['cve']}  {epss_text}  exploits={exploits.get('count', 0)} "
              f"(verified {exploits.get('verified_count', 0)})")
    if len(entries) > MAX_PRINT_ROWS:
        print(f"  ... and {len(entries) - MAX_PRINT_ROWS} more")


def _print_providers(report: dict) -> None:
    summary = report.get("summary") or {}
    print("providers status")
    for name, item in sorted((report.get("providers") or {}).items()):
        state = "configured" if item.get("configured") else "no key"
        print(f"  {name}: {state} ({item.get('note', '')})")
    print(f"subjects cached: {summary.get('subjects', 0)}  records: "
          f"{summary.get('records', 0)}  ok: {summary.get('ok', 0)}  "
          f"stale: {summary.get('stale', 0)}")
    for row in (report.get("results") or [])[:MAX_PRINT_ROWS]:
        print(f"  {row['subject']} [{row['provider']}]: {row['status']} "
              f"{row.get('detail', '')}")


def _command_status(args: argparse.Namespace) -> int:
    enrich = enrich_report(args.root, now=args.now)
    providers = providers_report(args.root, now=args.now)
    if args.json:
        _print_json({"enrich": enrich, "providers": providers})
        return 0
    _print_enrich(enrich)
    _print_providers(providers)
    return 0


def _command_epss(args: argparse.Namespace) -> int:
    cves = [item.upper() for item in args.cve] if args.cve else None
    result = enrich_run(args.root, cves=cves, bulk=args.bulk, exploits=False,
                        now=args.now)
    if args.json:
        _print_json(result)
        return 0
    epss = result.get("epss") or {}
    mode = "bulk" if args.bulk else "per-CVE"
    print(f"epss ({mode}): updated={epss.get('updated', 0)} "
          f"requested={epss.get('requested', 0)} at {epss.get('fetched_at', '')}")
    if epss.get("model_version"):
        print(f"model: {epss['model_version']} score date: {epss.get('score_date', '')}")
    return 0


def _command_exploits(args: argparse.Namespace) -> int:
    cves = [item.upper() for item in args.cve] if args.cve else None
    result = enrich_run(args.root, cves=cves, bulk=False, exploits=True,
                        now=args.now)
    if args.json:
        _print_json(result)
        return 0
    exploits = result.get("exploits") or {}
    print(f"exploit index: indexed_cves={exploits.get('indexed_cves', 0)} "
          f"indexed_exploits={exploits.get('indexed_exploits', 0)} "
          f"rows_scanned={exploits.get('rows_scanned', 0)} "
          f"built_at={exploits.get('built_at', '')}")
    return 0


def _command_providers(args: argparse.Namespace) -> int:
    if args.status:
        status = provider_status()
        if args.json:
            _print_json(status)
            return 0
        for name, item in sorted(status.items()):
            state = "configured" if item["configured"] else "no key"
            print(f"{name}: {state} ({item['note']})")
        return 0
    if args.all_subjects:
        ips, domains = subjects_from_config(args.root)
    else:
        ips, domains = list(args.ip or []), list(args.domain or [])
    if not ips and not domains:
        print("verify: no subjects; pass --ip/--domain or --all-subjects",
              file=sys.stderr)
        return 2
    providers = [name.lower() for name in (args.provider or [])] or None
    if providers:
        unknown = sorted(set(providers) - set(PROVIDERS))
        if unknown:
            print(f"verify: unknown provider(s): {', '.join(unknown)}", file=sys.stderr)
            return 2
    result = run_providers(args.root, ips=ips, domains=domains,
                           providers=providers, max_subjects=args.max,
                           now=args.now)
    if args.json:
        _print_json(result)
        return 0
    summary = result.get("summary") or {}
    print(f"providers run: subjects={summary.get('subjects', 0)} "
          f"checked={summary.get('checked', 0)} ok={summary.get('ok', 0)} "
          f"errors={summary.get('errors', 0)} rate_limited="
          f"{summary.get('rate_limited', 0)} no_key={summary.get('no_key', 0)}")
    for row in result.get("results", [])[:MAX_PRINT_ROWS]:
        print(f"  {row['subject']} [{row['provider']}]: {row['status']} "
              f"{row.get('detail', '')}")
    return 0


def _command_run(args: argparse.Namespace) -> int:
    ips, domains = subjects_from_config(args.root)
    result = {"fetched_at": args.now}
    result["epss"] = import_bulk_epss(args.root, now=args.now)
    result["exploits"] = build_exploit_index(args.root, now=args.now)
    if ips or domains:
        result["providers"] = run_providers(args.root, ips=ips, domains=domains,
                                            now=args.now)
    if args.json:
        _print_json(result)
        return 0
    epss = result.get("epss") or {}
    exploits = result.get("exploits") or {}
    print(f"run: epss_updated={epss.get('updated', 0)} "
          f"exploit_index={exploits.get('indexed_cves', 0)} cves")
    providers = result.get("providers")
    if providers:
        summary = providers.get("summary") or {}
        print(f"run: providers checked={summary.get('checked', 0)} "
              f"ok={summary.get('ok', 0)}")
    else:
        print("run: no exposure config subjects; providers skipped")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="enrich",
        description="Enrich Watchpost CVEs (EPSS, Exploit-DB) and assets (APIs).")
    subparsers = parser.add_subparsers(dest="command", required=True)

    status = subparsers.add_parser("status", help="Print enrichment and provider status.")
    status.add_argument("--root", default=".")
    status.add_argument("--now", default=None, help="ISO timestamp override")
    status.add_argument("--json", action="store_true")
    status.set_defaults(handler=_command_status)

    epss = subparsers.add_parser("epss", help="Fetch EPSS scores.")
    epss.add_argument("--root", default=".")
    epss.add_argument("--now", default=None, help="ISO timestamp override")
    epss.add_argument("--json", action="store_true")
    epss.add_argument("--bulk", action="store_true",
                      help="download the daily bulk CSV instead of per-CVE calls")
    epss.add_argument("--cve", action="append",
                      help="CVE id (repeatable); default: every CVE in the store")
    epss.set_defaults(handler=_command_epss)

    exploits = subparsers.add_parser(
        "exploits", help="Rebuild the Exploit-DB CVE index.")
    exploits.add_argument("--root", default=".")
    exploits.add_argument("--now", default=None, help="ISO timestamp override")
    exploits.add_argument("--json", action="store_true")
    exploits.add_argument("--cve", action="append",
                          help="CVE id (repeatable); default: every CVE in the store")
    exploits.set_defaults(handler=_command_exploits)

    providers = subparsers.add_parser(
        "providers", help="Run Shodan, GreyNoise and HIBP lookups.")
    providers.add_argument("--root", default=".")
    providers.add_argument("--now", default=None, help="ISO timestamp override")
    providers.add_argument("--json", action="store_true")
    providers.add_argument("--status", action="store_true",
                           help="print key configuration without fetching")
    providers.add_argument("--ip", action="append", help="IP subject (repeatable)")
    providers.add_argument("--domain", action="append", help="domain subject (repeatable)")
    providers.add_argument("--all-subjects", action="store_true", dest="all_subjects",
                           help="use the exposure config's IPs and domains")
    providers.add_argument("--provider", action="append",
                           help="provider name (repeatable); default: all configured")
    providers.add_argument("--max", type=int, default=32,
                           help="maximum subjects per run (default 32, cap 32)")
    providers.set_defaults(handler=_command_providers)

    run = subparsers.add_parser(
        "run", help="Refresh EPSS and the exploit index, then providers.")
    run.add_argument("--root", default=".")
    run.add_argument("--now", default=None, help="ISO timestamp override")
    run.add_argument("--json", action="store_true")
    run.set_defaults(handler=_command_run)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.handler(args)
    except EnrichError as exc:
        print(f"enrich: error: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"enrich: error: {type(exc).__name__}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())