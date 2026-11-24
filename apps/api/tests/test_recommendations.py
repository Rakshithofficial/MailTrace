from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.analyzers.types import Evidence, Finding
from app.db.base import Base
from app.db.enums import CaseStatus, Severity, Verdict
from app.db.models import InvestigationCase
from app.recommendations.service import RecommendationService


def make_session():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, expire_on_commit=False)()


def test_confirmed_phishtank_finding_has_block_recommendation():
    session = make_session()
    case = InvestigationCase(
        title="Confirmed phishing",
        status=CaseStatus.REVIEW,
        severity=Severity.MEDIUM,
        verdict=Verdict.SUSPICIOUS,
    )
    finding = Finding(
        rule_id="PT-001",
        category="THREAT_INTELLIGENCE",
        title="Confirmed phishing URL",
        description="Confirmed PhishTank match",
        severity="HIGH",
        score_contribution=25,
        confidence=0.99,
        evidence=[
            Evidence(
                type="url",
                value="https://evil.test/login",
                location="body",
                source="phishtank",
                limitations="PhishTank ID=123; verified=yes",
            )
        ],
    )

    recommendations = RecommendationService().generate(session, case, [finding])
    block = next(
        item
        for item in recommendations
        if item.action == "Block or quarantine the confirmed phishing URL"
    )

    assert block.evidence_reference == {"rule_ids": ["PT-001"]}
    assert block.priority.value == "HIGH"


def test_unknown_url_has_no_phishing_block_recommendation():
    session = make_session()
    case = InvestigationCase(
        title="Unknown URL",
        status=CaseStatus.REVIEW,
        severity=Severity.LOW,
        verdict=Verdict.INCONCLUSIVE,
    )

    recommendations = RecommendationService().generate(session, case, [])

    assert not any(
        "phishing" in item.action.lower() or "block" in item.action.lower()
        for item in recommendations
    )
