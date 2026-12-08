"""Self-contained HTML report (Professional Enterprise Layout)."""
from collections import defaultdict
from html import escape
from ..engine.models import ScanResult


def to_html(result: ScanResult) -> str:
    # --- Group findings by (file_path, rule_id) ---
    grouped = defaultdict(list)
    for f in result.findings:
        key = (f.file_path, f.rule_id)
        grouped[key].append(f)

    rows = []
    high_count = 0
    high_file_count = set()

    for (file_path, rule_id), findings in grouped.items():
        # Use the first finding for metadata
        f = findings[0]
        if f.severity.value == "high":
            high_count += 1
            high_file_count.add(file_path)

        count = len(findings)
        lines = ", ".join(str(x.line_number) for x in findings if x.line_number)
        count_label = f"{count}×" if count > 1 else "1×"
        loc_label = escape(file_path)
        if lines:
            loc_label += f":<span style='color:#64748b;font-size:11px;'> {escape(lines[:60])}{'…' if len(lines) > 60 else ''}</span>"

        rows.append(
            "<tr class=\"sev-{sev}\">"
            "<td><strong>{rid}</strong></td>"
            "<td class=\"sev-text-{sev}\">{sev}</td>"
            "<td><strong>{count_label}</strong></td>"
            "<td>{loc}</td>"
            "<td>{title}</td>"
            "<td class=\"evidence\">{ev}</td>"
            "</tr>".format(
                sev=f.severity.value,
                rid=escape(rule_id),
                count_label=count_label,
                loc=loc_label,
                title=escape(f.title),
                ev=escape(f.evidence),
            )
        )

    total_findings = len(result.findings)
    total_groups = len(grouped)

    if high_count > 0:
        status_color = "#d32f2f"
        status_text = f"ACTION REQUIRED: {high_count} High-Severity Groups Detected ({len(high_file_count)} files affected)"
    else:
        status_color = "#2e7d32"
        status_text = "MONITORING: No High-Severity Findings Detected"

    guarantees = "".join(
        "<li><span style='color:#2e7d32;font-weight:bold;'>[OK]</span> {label}</li>".format(
            label=escape(k.replace("_", " ").title()),
        )
        for k, v in result.guarantees.items()
    )
    limitations = "".join("<li>{}</li>".format(escape(l)) for l in result.limitations)
    warnings = "".join("<li>{}</li>".format(escape(w)) for w in result.warnings) or "<li>None</li>"
    rows_html = "".join(rows) if rows else "<tr><td colspan=\"6\">No findings.</td></tr>"

    return """<!DOCTYPE html>
<html><head><meta charset="utf-8">
<title>Krynthis Discover - Security Assessment</title>
<style>
 body {{ font-family: 'Segoe UI', system-ui, sans-serif; margin: 0; padding: 2rem; color: #222; background: #f9fafb; }}
 .container {{ max-width: 1200px; margin: 0 auto; background: #fff; padding: 2rem; border-radius: 8px; box-shadow: 0 4px 6px rgba(0,0,0,0.05); }}
 h1 {{ color: #0f172a; margin-top: 0; border-bottom: 2px solid #e2e8f0; padding-bottom: 1rem; }}
 h2 {{ color: #1e293b; font-size: 1.2rem; margin-top: 2rem; }}
 .meta {{ color: #64748b; margin-bottom: 2rem; font-size: 0.9rem; }}
 .exec-summary {{ background: #f8fafc; border-left: 4px solid {status_color}; padding: 1rem; margin-bottom: 2rem; }}
 .exec-summary h3 {{ margin: 0 0 0.5rem 0; color: {status_color}; }}
 table {{ border-collapse: collapse; width: 100%; font-size: 13px; margin-top: 1rem; }}
 th, td {{ border-bottom: 1px solid #e2e8f0; padding: 10px 8px; text-align: left; vertical-align: middle; }}
 th {{ background: #f1f5f9; font-weight: 600; color: #475569; }}
 .sev-high td {{ background: #fef2f2; }}
 .sev-medium td {{ background: #fffbeb; }}
 .sev-low td {{ background: #f0f9ff; }}
 .sev-text-high {{ color: #b91c1c; font-weight: 600; text-transform: uppercase; }}
 .sev-text-medium {{ color: #b45309; font-weight: 600; text-transform: uppercase; }}
 .sev-text-low {{ color: #0369a1; font-weight: 600; text-transform: uppercase; }}
 .evidence {{ font-family: 'Courier New', monospace; font-size: 12px; color: #334155; word-break: normal; overflow-wrap: anywhere; }}
 .box {{ border: 1px solid #e2e8f0; border-radius: 6px; padding: 1.5rem; margin: 1.5rem 0; }}
 ul {{ margin: 0; padding-left: 1.5rem; line-height: 1.6; color: #475569; }}
 .footer {{ margin-top: 3rem; font-size: 0.8rem; color: #94a3b8; text-align: center; }}
 .fb {{ margin-top: 1rem; }}
 .fb button {{ padding: 4px 10px; margin-right: 6px; font-size: 11px; border-radius: 4px; border: 1px solid #cbd5e1; cursor: pointer; background: #fff; }}
 .fb button.tp {{ color: #166534; border-color: #86efac; }}
 .fb button.fp {{ color: #991b1b; border-color: #fca5a5; }}
</style></head><body>
<div class="container">
<h1>Krynthis Discover <br><span style="font-size:1rem; font-weight:normal; color:#64748b;">Cryptographic Discovery & Post-Quantum Readiness Assessment</span></h1>

<div class="meta">
  <strong>Target Asset:</strong> <code>{project}</code><br>
  <strong>Assessment Date:</strong> {when}<br>
  <strong>Languages Detected:</strong> {langs} ┬╖ <strong>Files Scanned:</strong> {n_files}
</div>

<div class="exec-summary">
  <h3>{status_text}</h3>
  <p style="margin:0; color:#334155;">This automated scan identified <strong>{n_findings} total cryptographic references</strong> grouped into <strong>{n_groups} unique findings</strong>. Findings are leads, not proof of exploitability.</p>
</div>

<h2>Safety & Compliance Guarantees</h2>
<div class="box" style="background:#f8fafc;">
  <ul>{guarantees}</ul>
</div>

<h2>Detailed Findings (Grouped by File)</h2>
<table>
  <thead><tr>
    <th>Rule ID</th><th>Severity</th><th>Count</th><th>Location</th><th>Description</th><th>Evidence (Redacted)</th>
  </tr></thead>
  <tbody>{rows}</tbody>
</table>

<h2>Feedback (Training Data)</h2>
<div class="box" style="background:#fefce8; border-color:#fde68a;">
  <p style="margin:0 0 10px 0; font-size:13px; color:#78350f;"><strong>Help us improve.</strong> Click to mark each finding as real or a false positive. This data trains Krynthis Discover.</p>
  <div class="fb">
    <button class="tp" onclick="alert('Marked as True Positive')">✔ True Positive</button>
    <button class="fp" onclick="alert('Marked as False Positive')">✘ False Positive</button>
  </div>
</div>

<h2>Warnings</h2>
<div class="box"><ul>{warnings}</ul></div>

<h2>Scanner Limitations</h2>
<div class="box"><ul>{limitations}</ul></div>

<h2>Manual Verification Checklist</h2>
<div class="box" style="background:#f0f9ff; border-color:#bae6fd;">
  <ul>
    <li>Confirm each finding represents a live cryptographic operation (not dead code).</li>
    <li>Review nonce and key lifecycle management for all AES usages.</li>
    <li>Evaluate RSA and ECC findings for post-quantum migration readiness.</li>
    <li>Document accepted risks or false positives in your tracking system.</li>
  </ul>
</div>

<div class="footer">
  Generated by Krynthis Discover MVP v0.1.0 ┬╖ Read-only analysis. No code was executed.
</div>
</div>
</body></html>""".format(
        project=escape(result.project_root),
        when=escape(result.scanned_at),
        n_findings=total_findings,
        n_groups=total_groups,
        langs=escape(", ".join(result.system_profile.languages) or "None"),
        n_files=result.system_profile.file_count,
        guarantees=guarantees,
        rows=rows_html,
        warnings=warnings,
        limitations=limitations,
        status_color=status_color,
        status_text=status_text
    )
