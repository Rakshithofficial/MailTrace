import pytest

from app.analyzers.types import Evidence, Finding
from app.db.enums import CaseStatus, Severity, Verdict
from app.db.models import InvestigationCase
from app.risk.engine import RiskEngine
from app.services.investigation import determine_verdict


def finding(rule_id: str, category: str, contribution: int, title: str | None = None, severity: str = "MEDIUM") -> Finding:
    return Finding(
        rule_id=rule_id,
        category=category,
        title=title or rule_id,
        description="controlled test finding",
        severity=severity,
        score_contribution=contribution,
        confidence=0.9,
        evidence=[Evidence("test", rule_id, "fixture", "unit_test")],
    )


def test_benign_email_scores_low_with_no_contributors():
    result = RiskEngine().score([])

    assert result.score == 0
    assert result.raw_score == 0
    assert result.severity is Severity.LOW
    assert result.contributors == []


def test_medium_risk_email_uses_severity_band():
    result = RiskEngine().score([
        finding("SENDER-003", "SENDER", 10),
        finding("DOMAIN-003", "DOMAIN", 20),
    ])

    assert result.score == 30
    assert result.severity is Severity.MEDIUM
    assert [item.rule_id for item in result.contributors] == ["SENDER-003", "DOMAIN-003"]


def test_high_risk_email_is_stored_on_investigation_case():
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app.db.base import Base

    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine, expire_on_commit=False)()
    case = InvestigationCase(title="High-risk test", status=CaseStatus.RECEIVED, verdict=Verdict.INCONCLUSIVE)
    session.add(case)
    session.flush()

    result = RiskEngine().score_and_store(session, case, [
        finding("AUTH-001", "AUTHENTICATION", 15),
        finding("ATTACH-002", "ATTACHMENT", 15),
        finding("DOMAIN-001", "DOMAIN", 20),
    ])

    assert result.score == 50
    assert result.severity is Severity.HIGH
    assert case.risk_score == 50
    assert case.severity is Severity.HIGH


def test_multiple_simultaneous_findings_are_traceable_and_capped():
    findings = [
        finding("SENDER-003", "SENDER", 10),
        finding("DOMAIN-001", "DOMAIN", 20),
        finding("URL-003", "URL", 25),
        finding("AUTH-001", "AUTHENTICATION", 15),
        finding("ATTACH-002", "ATTACHMENT", 15),
        finding("CONTENT-001", "CONTENT", 10),
    ]
    result = RiskEngine().score(findings)

    assert result.raw_score == 95
    assert result.score == 95
    assert result.severity is Severity.CRITICAL
    assert sum(item.contribution for item in result.contributors) == result.score
    assert all(item.evidence for item in result.contributors)


def test_weights_are_configurable_and_duplicate_rules_are_counted_once():
    engine = RiskEngine(weights={"url": 2.0, "sender": 0.5})
    result = engine.score([
        finding("URL-003", "URL", 25),
        finding("URL-003", "URL", 25),
        finding("SENDER-003", "SENDER", 10),
    ])

    assert result.raw_score == 55
    assert result.score == 55
    assert [item.contribution for item in result.contributors] == [50, 5]


@pytest.mark.parametrize(
    ("score", "severity"),
    [
        (24, Severity.LOW),
        (25, Severity.MEDIUM),
        (49, Severity.MEDIUM),
        (50, Severity.HIGH),
        (74, Severity.HIGH),
        (75, Severity.CRITICAL),
        (100, Severity.CRITICAL),
    ],
)
def test_risk_score_boundaries(score, severity):
    result = RiskEngine().score([finding("BOUNDARY-001", "CONTENT", score)])

    assert result.score == score
    assert result.severity is severity


def test_duplicate_rule_category_contribution_is_not_inflated():
    result = RiskEngine().score([
        finding("DOMAIN-001", "DOMAIN", 20),
        finding("DOMAIN-001", "DOMAIN", 20),
    ])

    assert result.raw_score == 20
    assert len(result.contributors) == 1


def test_finding_severity_is_separate_from_aggregate_case_severity():
    result = RiskEngine().score([
        finding("ATTACH-001", "ATTACHMENT", 10, severity="HIGH"),
    ])

    assert result.score == 10
    assert result.severity is Severity.LOW


def test_pt001_always_produces_suspicious_verdict():
    assert determine_verdict([
        finding("PT-001", "THREAT_INTELLIGENCE", 25, severity="HIGH"),
    ]) is Verdict.SUSPICIOUS


def test_high_finding_produces_suspicious_verdict():
    assert determine_verdict([
        finding("AUTH-001", "AUTHENTICATION", 15, severity="HIGH"),
    ]) is Verdict.SUSPICIOUS


def test_low_structural_findings_remain_inconclusive():
    assert determine_verdict([
        finding("HEADER-001", "HEADER", 5, severity="LOW"),
    ]) is Verdict.INCONCLUSIVE


def test_multiple_corroborating_findings_produce_suspicious_verdict():
    assert determine_verdict([
        finding("DOMAIN-003", "DOMAIN", 10, severity="MEDIUM"),
        finding("CONTENT-002", "CONTENT", 15, severity="MEDIUM"),
    ]) is Verdict.SUSPICIOUS


def test_header001_high_severity_alone_remains_inconclusive():
    assert determine_verdict([
        finding("HEADER-001", "HEADER", 5, severity="HIGH"),
    ]) is Verdict.INCONCLUSIVE


def test_header002_critical_severity_alone_remains_inconclusive():
    assert determine_verdict([
        finding("HEADER-002", "HEADER", 10, severity="CRITICAL"),
    ]) is Verdict.INCONCLUSIVE


def test_two_findings_in_same_category_do_not_satisfy_corroboration():
    assert determine_verdict([
        finding("URL-001", "URL", 15, severity="MEDIUM"),
        finding("URL-003", "URL", 10, severity="MEDIUM"),
    ]) is Verdict.INCONCLUSIVE


def test_two_categories_totalling_24_points_remain_inconclusive():
    assert determine_verdict([
        finding("DOMAIN-003", "DOMAIN", 10, severity="MEDIUM"),
        finding("CONTENT-002", "CONTENT", 14, severity="MEDIUM"),
    ]) is Verdict.INCONCLUSIVE


def test_two_categories_totalling_25_points_are_suspicious():
    assert determine_verdict([
        finding("DOMAIN-003", "DOMAIN", 10, severity="MEDIUM"),
        finding("CONTENT-002", "CONTENT", 15, severity="MEDIUM"),
    ]) is Verdict.SUSPICIOUS


def test_empty_and_insufficient_findings_remain_inconclusive():
    assert determine_verdict([]) is Verdict.INCONCLUSIVE
    assert determine_verdict([
        finding("SENDER-003", "SENDER", 10, severity="MEDIUM"),
    ]) is Verdict.INCONCLUSIVE
