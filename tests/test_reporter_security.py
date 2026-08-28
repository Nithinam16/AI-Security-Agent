from reporter.pdf_generator import _render_html


def test_report_html_escapes_untrusted_text():
    analysis = {
        "case_id": "11111111-1111-1111-1111-111111111111",
        "generated_at": "2026-06-14T00:00:00Z",
        "priority": "P2",
        "requires_human_review": False,
        "executive_summary": "<script>alert('x')</script>",
        "attack_timeline": [],
        "iocs": [],
        "mitre_attack": [],
        "ids_classifications": [],
        "severity_reasoning": "review",
        "recommendations": ["<b>unsafe</b>"],
    }

    html = _render_html(analysis)
    assert "<script>alert('x')</script>" not in html
    assert "&lt;script&gt;" in html
    assert "<b>unsafe</b>" not in html
