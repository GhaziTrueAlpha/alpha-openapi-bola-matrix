#!/usr/bin/env python3
"""BOLA Matrix CLI: OpenAPI IDOR/BOLA authorization matrix planner and tester."""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import replace
from pathlib import Path

from bolamatrix.config import ConfigError, load_config, validate_base_url
from bolamatrix.report import to_json, to_markdown, to_text
from bolamatrix.scanner import build_plan, execute_scan, plan_to_dict
from bolamatrix.spec import SpecError, list_operations, load_spec


def build_parser():
    parser = argparse.ArgumentParser(prog="bola_matrix", description="OpenAPI BOLA/IDOR authorization matrix planner and tester.")
    sub = parser.add_subparsers(dest="command", required=True)

    list_parser = sub.add_parser("list", help="list operations discovered in an OpenAPI 3 JSON spec")
    list_parser.add_argument("--spec", required=True)
    list_parser.add_argument("--json", action="store_true", dest="as_json")

    plan_parser = sub.add_parser("plan", help="print the probe matrix without sending HTTP requests")
    plan_parser.add_argument("--spec", required=True)
    plan_parser.add_argument("--config", required=True)
    plan_parser.add_argument("--include-writes", action="store_true")
    plan_parser.add_argument("--json", action="store_true", dest="as_json")

    scan_parser = sub.add_parser("scan", help="execute probes against a base URL and report findings")
    scan_parser.add_argument("--spec", required=True)
    scan_parser.add_argument("--config", required=True)
    scan_parser.add_argument("--base-url", default=None, help="override config base_url (http/https, no query)")
    scan_parser.add_argument("--include-writes", action="store_true", help="also probe POST/PUT/PATCH/DELETE operations")
    scan_parser.add_argument("--timeout", type=float, default=None, help="per-request timeout in seconds (0.1-60)")
    scan_parser.add_argument("--report", default=None, help="write JSON report to this file")
    scan_parser.add_argument("--markdown", default=None, help="write Markdown report to this file")
    scan_parser.add_argument("--fail-on", choices=("none", "high", "critical"), default="high")
    scan_parser.add_argument("--json", action="store_true", dest="as_json")
    return parser


def _format_operation(operation):
    state = "auth" if operation.secured else "public"
    params = ",".join(operation.path_params) or "-"
    return f"{operation.method.upper():<6} {operation.path:<28} {operation.operation_id:<20} {state:<6} params={params}"


def _format_plan(probes, include_writes):
    lines = [f"Planned {len(probes)} probes (include_writes={str(bool(include_writes)).lower()})"]
    for probe in probes:
        lines.append(
            f"{probe.probe_id} {probe.method.upper():<6} {probe.path:<32} actor={probe.actor:<9} owner={str(probe.owner or 'n/a'):<9} {probe.kind}"
        )
    return "\n".join(lines) + "\n"


def cmd_list(args):
    operations = list_operations(load_spec(args.spec))
    if args.as_json:
        print(json.dumps([operation.to_dict() for operation in operations], indent=2))
    else:
        print(f"{len(operations)} operations in {args.spec}")
        for operation in operations:
            print(_format_operation(operation))
    return 0


def cmd_plan(args):
    operations = list_operations(load_spec(args.spec))
    config = load_config(args.config)
    probes = build_plan(operations, config, include_writes=args.include_writes)
    if args.as_json:
        print(json.dumps(plan_to_dict(probes, args.include_writes, args.spec), indent=2))
    else:
        print(_format_plan(probes, args.include_writes), end="")
    return 0


def cmd_scan(args):
    operations = list_operations(load_spec(args.spec))
    config = load_config(args.config)
    base_url = args.base_url if args.base_url is not None else config.base_url
    if not base_url:
        raise ConfigError("base URL required: pass --base-url or set base_url in config")
    base_url = validate_base_url(base_url)
    if args.timeout is not None:
        if not 0.1 <= args.timeout <= 60.0:
            raise ConfigError("timeout must be between 0.1 and 60 seconds")
        config = replace(config, timeout=float(args.timeout))
    config = replace(config, base_url=base_url)
    report = execute_scan(operations, config, base_url, include_writes=args.include_writes)
    report["spec"] = str(args.spec)
    report["config"] = str(args.config)
    if args.report is not None:
        target = Path(args.report)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(to_json(report), encoding="utf-8")
    if args.markdown is not None:
        target = Path(args.markdown)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(to_markdown(report), encoding="utf-8")
    print(to_json(report) if args.as_json else to_text(report), end="")
    active = {finding["severity"] for finding in report["findings"]}
    if args.fail_on == "critical" and "critical" in active:
        return 1
    if args.fail_on == "high" and active & {"critical", "high"}:
        return 1
    return 0


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "list":
            return cmd_list(args)
        if args.command == "plan":
            return cmd_plan(args)
        return cmd_scan(args)
    except (SpecError, ConfigError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
