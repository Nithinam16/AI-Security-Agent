from agent.agent_runner import _validate_analysis


def _valid_analysis() -> dict:
    return {
        "case_id": "11111111-1111-1111-1111-111111111111",
        "generated_at": "2026-06-14T04:00:00+00:00",
        "priority": "P1",
        "requires_human_review": False,
        "executive_summary": "Confirmed suspicious activity was detected.",
        "attack_timeline": [
            {
                "timestamp": "2026-06-14T04:00:00+00:00",
                "event": "Failed login burst",
                "source_ip": "203.0.113.77",
                "host": "webserver",
            }
        ],
        "iocs": [{"type": "ip", "value": "203.0.113.77", "frequency": 3}],
        "mitre_attack": [
            {
                "tactic": "Credential Access",
                "technique_id": "T1110",
                "technique_name": "Brute Force",
                "confidence": 0.9,
            }
        ],
        "ids_classifications": [
            {"host": "203.0.113.77", "predicted_class": "Attack", "confidence": 0.8}
        ],
        "severity_reasoning": "Multiple failed logins indicate likely brute force.",
        "recommendations": ["Block source IP", "Review authentication logs"],
    }


def test_validate_analysis_accepts_report_contract():
    analysis = _validate_analysis(_valid_analysis())

    assert analysis["priority"] == "P1"
    assert analysis["mitre_attack"][0]["technique_id"] == "T1110"


def test_validate_analysis_returns_review_fallback_for_bad_contract():
    bad = _valid_analysis()
    bad["priority"] = "P9"

    analysis = _validate_analysis(bad)

    assert analysis["requires_human_review"] is True
    assert analysis["priority"] == "P2"
    assert "schema validation" in analysis["severity_reasoning"]


def test_confidence_gate_removes_unknown_ids_evidence():
    from agent.agent_runner import _apply_confidence_gate

    analysis = _valid_analysis()
    analysis["ids_classifications"] = [
        {"host": "203.0.113.77", "predicted_class": "unknown", "confidence": 0.0}
    ]

    gated = _apply_confidence_gate(analysis)
    assert gated["ids_classifications"] == []


def test_confidence_gate_flags_low_confidence_non_normal_ids():
    from agent.agent_runner import _apply_confidence_gate

    analysis = _valid_analysis()
    analysis["ids_classifications"] = [
        {"host": "203.0.113.77", "predicted_class": "Probe", "confidence": 0.66}
    ]

    gated = _apply_confidence_gate(analysis)
    assert gated["requires_human_review"] is True
