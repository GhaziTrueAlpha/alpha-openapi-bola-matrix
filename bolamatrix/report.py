"""JSON, Markdown and terminal report rendering for BOLA Matrix."""
from __future__ import annotations

import json

MAX_CELL = 300


def md_escape(value):
    """Escape Markdown table delimiters, backslashes and newlines, then bound cell length."""
    text = "" if value is None else str(value)
    text = text.replace("\\", "\\\\").replace("|", "\\|")
    text = text.replace("\r", " ").replace("\n", " ").replace("\t", " ").strip()
    return text[:MAX_CELL]


def to_json(report):
    return json.dumps(report, indent=2) + "\n"


def to_text(report):
    summary = report["summary"]
    lines = [
        f"BOLA Matrix: {summary['planned_probes']} probes | {summary['findings']} findings "
        f"({summary['critical']} critical, {summary['high']} high) | {summary['review']} review | "
        f"{summary['denied']} denied | {summary['errors']} errors"
    ]
    for finding in report["findings"]:
        lines.append(
            f"[{finding['severity'].upper()}] {finding['id']} {finding['type']} {finding['method']} {finding['path']} "
            f"actor={finding['actor']} owner={finding['owner']} status={finding['actor_status']}/{finding['owner_status']}"
        )
    return "\n".join(lines) + "\n"


def to_markdown(report):
    summary = report["summary"]
    lines = [
        "# BOLA Matrix Report",
        "",
        f"- Base URL: {md_escape(report['base_url'])}",
        f"- Generated: {md_escape(report.get('generated_at', ''))}",
        f"- Probes: {summary['planned_probes']} | Findings: {summary['findings']} (critical {summary['critical']}, high {summary['high']}) | Review: {summary['review']} | Denied: {summary['denied']} | Errors: {summary['errors']}",
        "",
        "## Summary",
        "",
        "| Metric | Count |",
        "| --- | --- |",
        f"| Planned probes | {summary['planned_probes']} |",
        f"| Findings | {summary['findings']} |",
        f"| Critical | {summary['critical']} |",
        f"| High | {summary['high']} |",
        f"| Review | {summary['review']} |",
        f"| Denied | {summary['denied']} |",
        f"| Errors | {summary['errors']} |",
        "",
        "## Findings",
        "",
    ]
    if not report["findings"]:
        lines.append("No confirmed BOLA or authentication bypass findings.")
    else:
        lines.append("| ID | Severity | Type | Method | Path | Actor -> Owner | Status | Similarity |")
        lines.append("| --- | --- | --- | --- | --- | --- | --- | --- |")
        for finding in report["findings"]:
            similarity = "n/a" if finding["similarity"] is None else f"{finding['similarity']:.2f}"
            lines.append(
                f"| {md_escape(finding['id'])} | {md_escape(finding['severity'])} | {md_escape(finding['type'])} | "
                f"{md_escape(finding['method'])} | {md_escape(finding['path'])} | {md_escape(finding['actor'])} -> "
                f"{md_escape(finding['owner'] or 'n/a')} | {md_escape(finding['actor_status'])}/{md_escape(finding['owner_status'])} | {similarity} |"
            )
    lines.extend(["", "## Probe Matrix", "", "| Probe | Method | Path | Actor | Owner | Outcome | Reason |", "| --- | --- | --- | --- | --- | --- | --- |"])
    for probe in report["probes"]:
        lines.append(
            f"| {md_escape(probe['probe_id'])} | {md_escape(probe['method'].upper())} | {md_escape(probe['path'])} | "
            f"{md_escape(probe['actor'])} | {md_escape(probe['owner'] or 'n/a')} | {md_escape(probe['outcome'])} | {md_escape(probe['reason'])} |"
        )
    return "\n".join(lines) + "\n"
