"""Standalone TXT, HTML, and PDF report exporters for apkguard."""

from __future__ import annotations

import html
import textwrap
from datetime import datetime, timezone

from apkguard.models import ScanReport, Severity

_SEV_COLORS: dict[str, tuple[str, str]] = {
    "CRITICAL": ("#991b1b", "#fee2e2"),
    "HIGH": ("#b91c1c", "#fee2e2"),
    "MEDIUM": ("#854d0e", "#fef9c3"),
    "LOW": ("#166534", "#dcfce7"),
    "INFO": ("#475569", "#f1f5f9"),
    "CLEAN": ("#166534", "#dcfce7"),
}


def format_size(num_bytes: int) -> str:
    """Format byte size into a compact human-readable string."""
    size = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024.0 or unit == "GB":
            return f"{size:.1f} {unit}" if unit != "B" else f"{int(size)} B"
        size /= 1024.0
    return f"{num_bytes} B"


def format_txt(report: ScanReport) -> str:
    """Render a clean, plain-text structured security report with no ANSI codes."""
    meta = report.metadata
    schemes = ", ".join(meta.signing_schemes) if meta.signing_schemes else "UNSIGNED"
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    lines = [
        f"apkguard v{report.version} - Static Android APK Security Report",
        "=" * 72,
        f"Generated     : {generated_at}",
        f"Target        : {meta.file_name} ({format_size(meta.file_size_bytes)})",
        f"Package       : {meta.package_name or 'unknown'}",
        f"Version / SDK : {meta.version_name or '?'} (code {meta.version_code or '?'}) | "
        f"minSdk {meta.min_sdk or '?'} / targetSdk {meta.target_sdk or '?'}",
        f"SHA-256       : {meta.sha256}",
        f"Signing       : {schemes}",
    ]
    if meta.certificates:
        cert0 = meta.certificates[0]
        lines.append(
            f"Certificate   : {cert0['subject']} (exp: {cert0['not_valid_after'][:10]})"
        )
    lines.extend(
        [
            f"Scan Mode     : {report.mode.value.upper()}",
            f"Risk Score    : {report.risk_score}/100 ({report.risk_rating})",
            "",
            "Severity Summary",
            "-" * 72,
            "  "
            + " | ".join(
                f"{sev.value}: {report.severity_counts.get(sev.value, 0)}"
                for sev in Severity
            )
            + f" | Total: {len(report.findings)}",
            "",
        ]
    )

    if not report.findings:
        lines.append("No security issues or suspicious indicators detected.")
        return "\n".join(lines) + "\n"

    lines.append(f"Findings ({len(report.findings)})")
    lines.append("-" * 72)
    for idx, finding in enumerate(report.findings, start=1):
        lines.extend(
            [
                f"#{idx} [{finding.severity.value}] {finding.id} - {finding.title}",
                f"   Category : {finding.category} | {finding.masvs_tag}",
                f"   Details  : {finding.description}",
                f"   Evidence : {finding.evidence}",
                "   Fix      :",
            ]
        )
        for fix_line in finding.fix_snippet.splitlines():
            lines.append(f"     {fix_line}")
        lines.append("")

    return "\n".join(lines)


def format_html(report: ScanReport) -> str:
    """Render a self-contained, filterable HTML5 security report."""
    meta = report.metadata
    esc = html.escape
    schemes = ", ".join(meta.signing_schemes) if meta.signing_schemes else "UNSIGNED"
    cert_line = (
        f"{meta.certificates[0]['subject']} (exp {meta.certificates[0]['not_valid_after'][:10]})"
        if meta.certificates
        else "None"
    )
    rating_fg, rating_bg = _SEV_COLORS.get(report.risk_rating, ("#1e293b", "#e2e8f0"))
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    kpi_cards = []
    for sev in Severity:
        count = report.severity_counts.get(sev.value, 0)
        fg, bg = _SEV_COLORS[sev.value]
        kpi_cards.append(
            f'<button class="kpi" data-sev="{sev.value}" onclick="filterSev(\'{sev.value}\')" '
            f'style="border-color:{fg};background:{bg};color:{fg}">'
            f'<span class="kpi-num">{count}</span><span class="kpi-lbl">{sev.value}</span></button>'
        )

    finding_rows = []
    for idx, f in enumerate(report.findings, start=1):
        fg, bg = _SEV_COLORS[f.severity.value]
        finding_rows.append(
            f"""
            <tr class="finding-row" data-sev="{esc(f.severity.value)}">
              <td class="num">{idx}</td>
              <td><span class="badge" style="color:{fg};background:{bg}">{esc(f.severity.value)}</span></td>
              <td class="mono">{esc(f.id)}</td>
              <td>
                <div class="f-title">{esc(f.title)}</div>
                <div class="f-desc">{esc(f.description)}</div>
                <div class="f-ev"><strong>Evidence:</strong> <code>{esc(f.evidence)}</code></div>
                <details class="f-fix">
                  <summary>View remediation snippet</summary>
                  <pre><code>{esc(f.fix_snippet)}</code></pre>
                </details>
              </td>
              <td class="mono">{esc(f.category)}<br><span class="muted">{esc(f.masvs_tag)}</span></td>
            </tr>
            """
        )

    rows_html = (
        "\n".join(finding_rows)
        if finding_rows
        else '<tr><td colspan="5" class="empty">No security issues or suspicious indicators detected.</td></tr>'
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>apkguard Report - {esc(meta.file_name)}</title>
<style>
  :root {{ --bg:#f8fafc; --card:#ffffff; --text:#0f172a; --muted:#475569; --border:#e2e8f0; --accent:#16a34a; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--text); line-height:1.45; }}
  .wrap {{ max-width:1120px; margin:0 auto; padding:24px; }}
  .header {{ background:#0f172a; color:#f8fafc; border-radius:12px; padding:20px 24px; display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:16px; }}
  .brand {{ font-size:22px; font-weight:700; letter-spacing:0.4px; }}
  .sub {{ color:#94a3b8; font-size:13px; margin-top:4px; }}
  .score-box {{ padding:10px 18px; border-radius:10px; font-weight:700; font-size:18px; background:{rating_bg}; color:{rating_fg}; }}
  .actions {{ display:flex; gap:8px; margin-top:12px; }}
  .btn {{ background:var(--accent); color:#fff; border:0; border-radius:8px; padding:8px 14px; font-size:13px; font-weight:600; cursor:pointer; }}
  .btn-ghost {{ background:#1e293b; color:#e2e8f0; }}
  .card {{ background:var(--card); border:1px solid var(--border); border-radius:12px; padding:18px 20px; margin-top:16px; }}
  .meta-grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(260px,1fr)); gap:10px 20px; font-size:13px; }}
  .meta-k {{ color:var(--muted); font-weight:600; }}
  .mono {{ font-family:ui-monospace,SFMono-Regular,Consolas,monospace; font-size:12px; word-break:break-all; }}
  .kpis {{ display:flex; flex-wrap:wrap; gap:10px; margin-top:16px; align-items:center; }}
  .kpi {{ border:1px solid transparent; border-radius:10px; padding:10px 16px; min-width:96px; cursor:pointer; text-align:left; transition:box-shadow 0.15s; }}
  .kpi.active {{ box-shadow:0 0 0 2px #0f172a; }}
  .kpi-num {{ display:block; font-size:20px; font-weight:800; }}
  .kpi-lbl {{ font-size:11px; font-weight:700; letter-spacing:0.5px; }}
  .toolbar {{ display:flex; flex-wrap:wrap; justify-content:space-between; gap:10px; margin-bottom:12px; align-items:center; }}
  input[type=search] {{ padding:8px 12px; border:1px solid var(--border); border-radius:8px; min-width:260px; font-size:13px; }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; }}
  th, td {{ text-align:left; padding:10px 12px; border-top:1px solid var(--border); vertical-align:top; }}
  th {{ color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:0.4px; border-top:0; }}
  .badge {{ display:inline-block; padding:2px 8px; border-radius:999px; font-size:11px; font-weight:700; }}
  .f-title {{ font-weight:700; margin-bottom:4px; }}
  .f-desc {{ color:var(--muted); font-size:12.5px; margin-bottom:6px; }}
  .f-ev {{ font-size:12.5px; margin-bottom:6px; }}
  .f-fix summary {{ cursor:pointer; color:var(--accent); font-size:12px; font-weight:600; }}
  pre {{ background:#0f172a; color:#e2e8f0; padding:10px 12px; border-radius:8px; overflow-x:auto; font-size:12px; margin:6px 0 0; }}
  .muted {{ color:var(--muted); }}
  .empty {{ text-align:center; padding:24px; color:#166534; font-weight:600; }}
  @media print {{
    body {{ background:#fff; }}
    .actions, .toolbar input {{ display:none; }}
    details.f-fix {{ display:block; }}
    .card {{ break-inside:avoid; }}
  }}
</style>
</head>
<body>
<div class="wrap">
  <div class="header">
    <div>
      <div class="brand">apkguard v{esc(report.version)} &mdash; Security Audit Report</div>
      <div class="sub">Mode: {esc(report.mode.value.upper())} &bull; Generated: {esc(generated_at)}</div>
      <div class="actions">
        <button class="btn" onclick="window.print()">Print / Save as PDF</button>
        <button class="btn btn-ghost" onclick="filterSev('ALL')">Show All ({len(report.findings)})</button>
      </div>
    </div>
    <div class="score-box">Risk Score: {report.risk_score}/100 ({esc(report.risk_rating)})</div>
  </div>

  <div class="card meta-grid">
    <div><span class="meta-k">Target:</span> {esc(meta.file_name)} ({format_size(meta.file_size_bytes)})</div>
    <div><span class="meta-k">Package:</span> {esc(meta.package_name or 'unknown')}</div>
    <div><span class="meta-k">Version / SDK:</span> {esc(meta.version_name or '?')} (code {esc(meta.version_code or '?')}) | min {esc(meta.min_sdk or '?')} / target {esc(meta.target_sdk or '?')}</div>
    <div><span class="meta-k">Signing:</span> {esc(schemes)}</div>
    <div><span class="meta-k">Certificate:</span> {esc(cert_line)}</div>
    <div><span class="meta-k">SHA-256:</span> <span class="mono">{esc(meta.sha256)}</span></div>
  </div>

  <div class="kpis">
    {''.join(kpi_cards)}
  </div>

  <div class="card">
    <div class="toolbar">
      <strong>Findings (<span id="shownCount">{len(report.findings)}</span> of {len(report.findings)})</strong>
      <input id="searchBox" type="search" placeholder="Search findings, evidence, MASVS..." oninput="applyFilters()" />
    </div>
    <table>
      <thead>
        <tr><th>#</th><th>Severity</th><th>Rule</th><th>Details &amp; Remediation</th><th>Category / MASVS</th></tr>
      </thead>
      <tbody>
        {rows_html}
      </tbody>
    </table>
  </div>
</div>
<script>
let activeSev = 'ALL';
function filterSev(sev) {{
  activeSev = (activeSev === sev) ? 'ALL' : sev;
  document.querySelectorAll('.kpi').forEach(btn => {{
    btn.classList.toggle('active', btn.dataset.sev === activeSev);
  }});
  applyFilters();
}}
function applyFilters() {{
  const q = (document.getElementById('searchBox').value || '').toLowerCase();
  const rows = document.querySelectorAll('.finding-row');
  let shown = 0;
  rows.forEach(r => {{
    const matchSev = (activeSev === 'ALL' || r.dataset.sev === activeSev);
    const matchTxt = (!q || r.innerText.toLowerCase().includes(q));
    const ok = matchSev && matchTxt;
    r.style.display = ok ? '' : 'none';
    if (ok) shown++;
  }});
  document.getElementById('shownCount').textContent = shown;
}}
</script>
</body>
</html>
"""


def _pdf_escape(text: str) -> str:
    """Escape text for PDF literal strings using Latin-1-safe characters."""
    ascii_safe = text.encode("latin-1", errors="replace").decode("latin-1")
    return ascii_safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def format_pdf(report: ScanReport) -> bytes:
    """Generate a clean, multi-page PDF 1.4 report with zero external dependencies."""
    lines_with_style: list[tuple[str, str, int]] = []
    meta = report.metadata
    schemes = ", ".join(meta.signing_schemes) if meta.signing_schemes else "UNSIGNED"

    def add_wrapped(text: str, font: str = "F1", size: int = 9, width: int = 92, indent: str = "") -> None:
        for raw_line in text.splitlines() or [""]:
            wrapped = textwrap.wrap(raw_line, width=width, subsequent_indent="  ") or [""]
            for part in wrapped:
                lines_with_style.append((font, size, f"{indent}{part}"))

    add_wrapped(f"apkguard v{report.version} - Static Android APK Security Report", font="F2", size=14, width=68)
    add_wrapped(
        f"Risk Score: {report.risk_score}/100 ({report.risk_rating})  |  Mode: {report.mode.value.upper()}",
        font="F2",
        size=11,
        width=78,
    )
    add_wrapped("-" * 92, font="F3", size=8, width=96)
    add_wrapped(f"Target:  {meta.file_name} ({format_size(meta.file_size_bytes)})", font="F1", size=9)
    add_wrapped(
        f"Package: {meta.package_name or 'unknown'}  |  Version: {meta.version_name or '?'} (code {meta.version_code or '?'})",
        font="F1",
        size=9,
    )
    add_wrapped(f"SDKs:    minSdk {meta.min_sdk or '?'} / targetSdk {meta.target_sdk or '?'}  |  Signing: {schemes}", font="F1", size=9)
    add_wrapped(f"SHA-256: {meta.sha256}", font="F3", size=8, width=96)
    sev_line = "  |  ".join(f"{s.value}: {report.severity_counts.get(s.value, 0)}" for s in Severity)
    add_wrapped(f"Summary: {sev_line}  |  Total: {len(report.findings)}", font="F2", size=9)
    add_wrapped("", font="F1", size=8)

    if not report.findings:
        add_wrapped("No security issues or suspicious indicators detected.", font="F2", size=10)
    else:
        for idx, f in enumerate(report.findings, start=1):
            add_wrapped(f"#{idx} [{f.severity.value}] {f.id}: {f.title}", font="F2", size=10, width=82)
            add_wrapped(f"Category: {f.category} | {f.masvs_tag}", font="F1", size=8, indent="   ")
            add_wrapped(f"Details:  {f.description}", font="F1", size=9, width=88, indent="   ")
            add_wrapped(f"Evidence: {f.evidence}", font="F3", size=8, width=90, indent="   ")
            add_wrapped("Fix:", font="F2", size=8, indent="   ")
            add_wrapped(f.fix_snippet, font="F3", size=8, width=88, indent="     ")
            add_wrapped("", font="F1", size=6)

    # Paginate across US Letter (612 x 792 pt)
    pages_ops: list[str] = []
    current_ops: list[str] = []
    y = 752
    bottom_margin = 48

    for font, size, text in lines_with_style:
        leading = size + 4
        if y - leading < bottom_margin:
            pages_ops.append("\n".join(current_ops))
            current_ops = []
            y = 752
        current_ops.append(f"BT /{font} {size} Tf 44 {y} Td ({_pdf_escape(text)}) Tj ET")
        y -= leading

    if current_ops or not pages_ops:
        pages_ops.append("\n".join(current_ops))

    # Assemble PDF objects
    objects: list[bytes] = []

    def add_obj(body: bytes) -> int:
        objects.append(body)
        return len(objects)

    catalog_id = add_obj(b"")  # placeholder 1
    pages_id = add_obj(b"")  # placeholder 2
    f1_id = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    f2_id = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")
    f3_id = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>")

    page_ids: list[int] = []
    for page_num, ops in enumerate(pages_ops, start=1):
        footer = f"\nBT /F1 8 Tf 44 26 Td (apkguard v{report.version} - Page {page_num} of {len(pages_ops)}) Tj ET"
        stream_bytes = (ops + footer).encode("latin-1", errors="replace")
        content_id = add_obj(
            f"<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"\nendstream"
        )
        page_id = add_obj(
            f"<< /Type /Page /Parent {pages_id} 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 {f1_id} 0 R /F2 {f2_id} 0 R /F3 {f3_id} 0 R >> >> "
            f"/Contents {content_id} 0 R >>".encode("ascii")
        )
        page_ids.append(page_id)

    kids = " ".join(f"{pid} 0 R" for pid in page_ids)
    objects[catalog_id - 1] = f"<< /Type /Catalog /Pages {pages_id} 0 R >>".encode("ascii")
    objects[pages_id - 1] = f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>".encode("ascii")

    pdf_out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    xref_offsets: list[int] = [0]
    for obj_num, obj_body in enumerate(objects, start=1):
        xref_offsets.append(len(pdf_out))
        pdf_out.extend(f"{obj_num} 0 obj\n".encode("ascii"))
        pdf_out.extend(obj_body)
        pdf_out.extend(b"\nendobj\n")

    xref_pos = len(pdf_out)
    pdf_out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    pdf_out.extend(b"0000000000 65535 f \n")
    for offset in xref_offsets[1:]:
        pdf_out.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    pdf_out.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root {catalog_id} 0 R >>\n"
        f"startxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(pdf_out)
