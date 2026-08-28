"""
P3-T2 + P3-T3 — PDF generator + report storage.

Renders Jinja2 template → HTML → WeasyPrint → PDF bytes.
Saves PDF to REPORTS_DIR and creates DB record.

Acceptance:
    3 mock PDFs generated, <500KB each, no CSS breakage.
    DB row created on every generation; filter by priority works.
"""
from __future__ import annotations
import os, uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import structlog
from jinja2 import Environment, FileSystemLoader, select_autoescape

log = structlog.get_logger(__name__)

_TEMPLATE_DIR = Path(__file__).parent / "templates"
_REPORTS_DIR  = Path(os.getenv("REPORTS_DIR", "./reports"))
_REPORTS_DIR.mkdir(parents=True, exist_ok=True)

_jinja_env = Environment(
    loader=FileSystemLoader(str(_TEMPLATE_DIR)),
    autoescape=select_autoescape(["html", "xml"]),
)


def _render_html(analysis: dict[str, Any]) -> str:
    """Render and sanitize HTML before PDF generation."""
    tpl = _jinja_env.get_template("incident_report.html")
    html = tpl.render(data=analysis)

    # Final rendering-boundary cleanup for Windows/UTF-8 mojibake.
    replacements = {
        "â€”": "N/A",
        "â€“": "-",
        "â†’": "",
        "ðŸ›¡ï¸": "",
        "ðŸ›¡": "",
        "âš ï¸": "",
        "→": "",
        "—": "-",
        "–": "-",
    }

    for bad, replacement in replacements.items():
        html = html.replace(bad, replacement)

    # Disable recommendation pseudo-element arrows regardless of
    # whether the template contains a Unicode glyph or CSS escape.
    html = html.replace(
        'content: "\\2192";',
        'content: "";',
    )
    html = html.replace(
        'content: "→";',
        'content: "";',
    )

    return html


def generate_pdf(analysis: dict[str, Any]) -> str:
    """
    Generate PDF from analysis dict.
    Returns absolute path to saved PDF file.
    Falls back to HTML if WeasyPrint unavailable.
    """
    case_id  = analysis.get("case_id", str(uuid.uuid4()))
    ts_str   = datetime.now(tz=timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    filename = f"case_{case_id[:8]}_{ts_str}.pdf"
    out_path = _REPORTS_DIR / filename

    html_str = _render_html(analysis)

    try:
        from weasyprint import HTML
        HTML(string=html_str, base_url=str(_TEMPLATE_DIR)).write_pdf(str(out_path))
        log.info("pdf_generated", path=str(out_path), case_id=case_id)
    except ImportError:
        log.warning("weasyprint_not_installed", fallback="html")
        out_path = out_path.with_suffix(".html")
        out_path.write_text(html_str, encoding="utf-8")
        log.info("html_fallback_written", path=str(out_path))

    size_kb = out_path.stat().st_size / 1024
    log.info("report_saved", path=str(out_path), size_kb=round(size_kb, 1))
    return str(out_path)


def save_report_record(
    analysis: dict[str, Any],
    pdf_path: str,
) -> "ReportRecord":
    """Persist report metadata to DB. Returns the ReportRecord instance."""
    from db.session import get_session
    from db.models import ReportRecord

    session = get_session()
    try:
        rec = ReportRecord(
            case_id              = analysis.get("case_id"),
            incident_id          = analysis.get("incident_id"),
            priority             = analysis.get("priority"),
            generated_at         = datetime.now(tz=timezone.utc),
            pdf_path             = pdf_path,
            ttps                 = analysis.get("mitre_attack", []),
            iocs                 = analysis.get("iocs", []),
            analyst_reviewed     = False,
            requires_human_review = analysis.get("requires_human_review", False),
            analysis_json        = analysis,
        )
        session.add(rec)
        session.commit()
        session.refresh(rec)
        log.info("report_record_saved", case_id=rec.case_id, priority=rec.priority)
        return rec
    except Exception as exc:
        session.rollback()
        log.error("report_record_save_failed", error=str(exc))
        raise
    finally:
        session.close()


def generate_and_save(analysis: dict[str, Any]) -> dict[str, str]:
    """
    Full pipeline: render → PDF → DB record.
    Returns {"pdf_path": ..., "case_id": ...}.
    """
    pdf_path = generate_pdf(analysis)
    save_report_record(analysis, pdf_path)
    return {"pdf_path": pdf_path, "case_id": analysis.get("case_id")}
