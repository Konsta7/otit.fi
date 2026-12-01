#!/usr/bin/env python3
"""Aggregate security scanner outputs into a single Markdown summary.

Reads the raw reports produced by the Security Pipeline workflow:

    npm-audit.json   (npm audit --json)
    gitleaks.json    (gitleaks, redacted)
    semgrep.json     (semgrep --json)
    trivy.json       (trivy fs --format json)
    *.sarif          (CodeQL, one file per language)
    bandit.json      (bandit -f json)

and writes one Markdown report. Missing or unreadable reports are shown as
warnings instead of crashing, so a failed scanner never hides the others.
Secret values are never printed (Gitleaks runs with --redact).
"""
import argparse
import json
import os
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"]
RANK = {s: i for i, s in enumerate(SEVERITIES)}
ICON = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🔵", "INFO": "⚪", "UNKNOWN": "⚪"}
ALIASES = {"MODERATE": "MEDIUM", "ERROR": "HIGH", "WARNING": "MEDIUM", "NOTE": "LOW", "NONE": "INFO"}


def norm(sev):
    sev = str(sev or "").upper()
    sev = ALIASES.get(sev, sev)
    return sev if sev in RANK else "UNKNOWN"


def cell(value, limit=180):
    """Make a string safe for a Markdown table cell."""
    text = " ".join(str(value if value is not None else "").split())
    text = text.replace("|", "\\|").replace("`", "'")
    return text if len(text) <= limit else text[: limit - 1] + "…"


class Report:
    def __init__(self, name, scope, raw_files):
        self.name = name
        self.scope = scope
        self.raw_files = raw_files
        self.status = "ok"  # ok | missing | error
        self.note = ""
        self.findings = []

    def add(self, severity, rule, location, description):
        self.findings.append(
            {"severity": norm(severity), "rule": rule, "location": location, "description": description}
        )

    def fail(self, status, note):
        self.status, self.note = status, note
        return self

    @property
    def counts(self):
        return Counter(f["severity"] for f in self.findings)


def load_json(path):
    if not path.exists():
        return None, "missing"
    try:
        text = path.read_text(encoding="utf-8").strip()
        return (json.loads(text) if text else None), ("error" if not text else None)
    except (OSError, ValueError) as exc:
        return None, f"error: {exc}"


def start(name, scope, path):
    report = Report(name, scope, [path.name])
    data, err = load_json(path)
    if err == "missing":
        return report.fail("missing", "No report found. The job may have failed or been skipped."), None
    if err or data is None:
        return report.fail("error", f"Report could not be read ({err or 'empty file'})."), None
    return report, data


# ---------------------------------------------------------------- parsers
def parse_npm(path):
    report, data = start("npm audit", "`themes/mainroad` dependencies", path)
    if data is None:
        return report
    if isinstance(data, dict) and data.get("error"):
        return report.fail("error", f"npm audit failed: {data['error'].get('summary') or data['error'].get('code')}")
    for name, vuln in (data.get("vulnerabilities") or {}).items():
        advisories = [v for v in vuln.get("via", []) if isinstance(v, dict)]
        if advisories:
            title = "; ".join(sorted({a.get("title", "") for a in advisories if a.get("title")}))
        else:
            title = "Vulnerable via " + ", ".join(str(v) for v in vuln.get("via", []))
        fix = vuln.get("fixAvailable")
        fix_text = "no fix available" if not fix else "fix available" if fix is True else f"fix: {fix.get('name')}@{fix.get('version')}"
        kind = "direct" if vuln.get("isDirect") else "transitive"
        report.add(vuln.get("severity"), name, f"{name} {vuln.get('range', '')} ({kind})", f"{title} — {fix_text}")
    return report


def parse_gitleaks(path):
    report, data = start("Gitleaks", "Full git history", path)
    if data is None:
        return report
    for leak in data:
        commit = (leak.get("Commit") or "")[:8]
        report.add(
            "HIGH",
            leak.get("RuleID"),
            f"{leak.get('File')}:{leak.get('StartLine')} @ {commit}",
            f"{leak.get('Description', 'Potential secret')} (value redacted)",
        )
    return report


def parse_semgrep(path):
    report, data = start("Semgrep", "Source code (SAST)", path)
    if data is None:
        return report
    for r in data.get("results", []):
        extra = r.get("extra", {})
        report.add(
            extra.get("severity"),
            r.get("check_id", "").split(".")[-1],
            f"{r.get('path')}:{r.get('start', {}).get('line')}",
            extra.get("message"),
        )
    return report


def parse_trivy(path):
    report, data = start("Trivy", "Filesystem: dependencies, secrets, IaC/config", path)
    if data is None:
        return report
    for res in data.get("Results", []) or []:
        target = res.get("Target")
        for v in res.get("Vulnerabilities") or []:
            fixed = v.get("FixedVersion")
            report.add(
                v.get("Severity"),
                v.get("VulnerabilityID"),
                f"{target}: {v.get('PkgName')} {v.get('InstalledVersion')}",
                f"{v.get('Title', '')} — " + (f"fixed in {fixed}" if fixed else "no fix available"),
            )
        for m in res.get("Misconfigurations") or []:
            report.add(m.get("Severity"), m.get("ID"), target, m.get("Title") or m.get("Message"))
        for s in res.get("Secrets") or []:
            report.add(s.get("Severity"), s.get("RuleID"), f"{target}:{s.get('StartLine')}", s.get("Title"))
    return report


def parse_codeql(reports_dir):
    files = sorted(reports_dir.glob("*.sarif"))
    report = Report("CodeQL", "JavaScript/TypeScript, Python (SAST)", [f.name for f in files])
    if not files:
        return report.fail("missing", "No SARIF files found. The CodeQL jobs may have failed or been skipped.")
    problems = []
    for f in files:
        data, err = load_json(f)
        if err or data is None:
            problems.append(f.name)
            continue
        for run in data.get("runs", []):
            rules = {r["id"]: r for r in run.get("tool", {}).get("driver", {}).get("rules", []) if "id" in r}
            for res in run.get("results", []):
                rule = rules.get(res.get("ruleId"), {})
                score = (rule.get("properties") or {}).get("security-severity")
                try:
                    score = float(score)
                    sev = "CRITICAL" if score >= 9 else "HIGH" if score >= 7 else "MEDIUM" if score >= 4 else "LOW"
                except (TypeError, ValueError):
                    sev = res.get("level") or (rule.get("defaultConfiguration") or {}).get("level")
                loc = (res.get("locations") or [{}])[0].get("physicalLocation", {})
                uri = loc.get("artifactLocation", {}).get("uri", "?")
                line = loc.get("region", {}).get("startLine", "?")
                report.add(sev, res.get("ruleId"), f"{uri}:{line}", res.get("message", {}).get("text"))
    if problems:
        report.note = "Unreadable SARIF: " + ", ".join(problems)
        if not report.findings:
            report.status = "error"
    return report


def parse_bandit(path):
    report, data = start("Bandit", "Python code (`*.py`)", path)
    if data is None:
        return report
    for r in data.get("results", []):
        report.add(
            r.get("issue_severity"),
            f"{r.get('test_id')} {r.get('test_name')}",
            f"{str(r.get('filename')).lstrip('./')}:{r.get('line_number')}",
            f"{r.get('issue_text')} (confidence: {r.get('issue_confidence')})",
        )
    if data.get("errors"):
        report.note = f"{len(data['errors'])} file(s) could not be scanned."
    return report


# --------------------------------------------------------------- rendering
def status_label(r):
    if r.status == "missing":
        return "⚠️ No report"
    if r.status == "error":
        return "⚠️ Error"
    return "✅ Clean" if not r.findings else "❌ Findings"


def render(reports, max_rows, meta):
    total = Counter()
    for r in reports:
        total.update(r.counts)
    blocking = total["CRITICAL"] + total["HIGH"]
    incomplete = [r.name for r in reports if r.status != "ok"]

    out = ["# 🔒 Security Pipeline Summary", ""]
    for key, value in meta:
        if value:
            out.append(f"- **{key}:** {value}")
    out.append("")
    if blocking:
        out.append(f"> ❌ **{blocking} critical/high finding(s)** need attention.")
    else:
        out.append("> ✅ **No critical or high findings** in the scans that completed.")
    if incomplete:
        out.append(f"> ⚠️ Incomplete results for: {', '.join(incomplete)}.")
    out += ["", "## Overview", "",
            "| Tool | Scope | Status | Critical | High | Medium | Low | Info | Total |",
            "|---|---|---|---:|---:|---:|---:|---:|---:|"]
    for r in reports:
        c = r.counts
        info = c["INFO"] + c["UNKNOWN"]
        out.append(
            f"| {r.name} | {r.scope} | {status_label(r)} | {c['CRITICAL']} | {c['HIGH']} | "
            f"{c['MEDIUM']} | {c['LOW']} | {info} | {len(r.findings)} |"
        )
    out.append(
        f"| **Total** | | | **{total['CRITICAL']}** | **{total['HIGH']}** | **{total['MEDIUM']}** | "
        f"**{total['LOW']}** | **{total['INFO'] + total['UNKNOWN']}** | **{sum(total.values())}** |"
    )

    out += ["", "## Details", ""]
    for r in reports:
        out += [f"### {r.name}", ""]
        if r.status != "ok":
            out += [f"⚠️ {r.note}", ""]
            continue
        if r.note:
            out += [f"_Note: {r.note}_", ""]
        if not r.findings:
            out += ["✅ No findings.", ""]
            continue
        ordered = sorted(r.findings, key=lambda f: (RANK[f["severity"]], str(f["rule"]), str(f["location"])))
        out += ["| Severity | Rule / ID | Location | Description |", "|---|---|---|---|"]
        for f in ordered[:max_rows]:
            out.append(
                f"| {ICON[f['severity']]} {f['severity']} | {cell(f['rule'], 80)} | "
                f"{cell(f['location'], 100)} | {cell(f['description'])} |"
            )
        if len(ordered) > max_rows:
            out += ["", f"_…and {len(ordered) - max_rows} more. Full data: {', '.join(f'`{n}`' for n in r.raw_files)} "
                        "in the raw-reports artifact._"]
        out.append("")

    out += ["---", "_Generated by `.github/scripts/generate_security_summary.py`. "
            "Raw scanner output is available in the workflow artifacts._", ""]
    return "\n".join(out), total


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--reports-dir", default="reports", type=Path)
    ap.add_argument("--output", default="security-reports/security-summary.md", type=Path)
    ap.add_argument("--max-rows", type=int, default=25, help="Max findings listed per tool")
    ap.add_argument("--fail-on", choices=["none", "critical", "high", "medium", "low"], default="none",
                    help="Exit non-zero if findings at or above this severity exist")
    args = ap.parse_args()

    d = args.reports_dir
    reports = [
        parse_npm(d / "npm-audit.json"),
        parse_gitleaks(d / "gitleaks.json"),
        parse_semgrep(d / "semgrep.json"),
        parse_trivy(d / "trivy.json"),
        parse_codeql(d),
        parse_bandit(d / "bandit.json"),
    ]

    env = os.environ
    run_url = (f"{env['GITHUB_SERVER_URL']}/{env['GITHUB_REPOSITORY']}/actions/runs/{env['GITHUB_RUN_ID']}"
               if env.get("GITHUB_RUN_ID") and env.get("GITHUB_REPOSITORY") else "")
    meta = [
        ("Repository", env.get("GITHUB_REPOSITORY")),
        ("Ref", env.get("GITHUB_REF_NAME")),
        ("Commit", (env.get("GITHUB_SHA") or "")[:10]),
        ("Workflow run", run_url),
        ("Generated", datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")),
    ]

    markdown, total = render(reports, args.max_rows, meta)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(markdown, encoding="utf-8")
    print(f"Wrote {args.output} ({sum(total.values())} findings)")

    if args.fail_on != "none":
        limit = RANK[args.fail_on.upper()]
        hits = sum(n for sev, n in total.items() if RANK[sev] <= limit)
        if hits:
            print(f"::error::{hits} finding(s) at or above '{args.fail_on}' severity")
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
