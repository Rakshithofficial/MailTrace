import json
from pathlib import Path

from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.db.base import Base
from app.db.models import AnalysisRun, Finding, FindingEvidence, InvestigationCase, Report
from app.integrations.explanation.fallback import FallbackExplanationProvider
from app.integrations.explanation.service import ExplanationService
from app.integrations.threat_intel.local import NoOpProvider
from app.integrations.threat_intel.service import ThreatIntelService
from app.integrations.threat_intel.local import LocalProvider
from app.services.investigation import InvestigationService
from app.reports.service import ReportService


def test_controlled_eml_runs_complete_offline_pipeline(tmp_path):
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine, expire_on_commit=False)()
    service = InvestigationService(
        session,
        threat_intel=ThreatIntelService([NoOpProvider()]),
        explanation=ExplanationService([], FallbackExplanationProvider()),
        raw_root=tmp_path / "raw",
        report_root=tmp_path / "reports",
    )
    fixture = Path(__file__).parents[3] / "sample_data" / "phishing" / "local-analysis-basic.eml"

    result = service.investigate(fixture.read_bytes(), "campaign-a.eml")
    related_result = service.investigate(fixture.read_bytes(), "campaign-b.eml")

    assert result["status"] == "REVIEW"
    assert result["verdict"] == "SUSPICIOUS"
    assert result["analysis"]["findings"]
    assert result["analysis"]["risk"]["score"] > 0
    assert result["analysis"]["risk"]["severity"] in {"MEDIUM", "HIGH", "CRITICAL"}
    assert result["analysis"]["enrichment"]["status"] == "unavailable"
    assert result["analysis"]["explanation"]["status"] == "fallback"
    assert result["analysis"]["recommendations"]
    assert result["analysis"]["report"]["format"] == "json"
    assert related_result["analysis"]["relationships"]
    assert related_result["analysis"]["campaign"] is not None
    assert session.scalar(select(AnalysisRun).where(AnalysisRun.case_id == result["id"])) is not None
    assert session.scalar(select(Finding).where(Finding.case_id == result["id"])) is not None
    assert session.scalar(select(Report).where(Report.case_id == result["id"])) is not None
    report_path = Path(result["analysis"]["report"]["content_reference"])
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["sections"]["case"]["data"]["verdict"] == "SUSPICIOUS"


def test_phishtank_match_persists_finding_scores_risk_and_reaches_report(tmp_path):
    csv_path = tmp_path / "phishtank.csv"
    csv_path.write_text(
        "phish_id,url,verified,verification_time\n"
        "98765,https://evil.test/login,yes,2026-11-20T00:01:00Z\n",
        encoding="utf-8",
    )
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine, expire_on_commit=False)()
    provider = LocalProvider(csv_path=csv_path)
    service = InvestigationService(
        session,
        threat_intel=ThreatIntelService([provider]),
        explanation=ExplanationService([], FallbackExplanationProvider()),
        raw_root=tmp_path / "raw",
        report_root=tmp_path / "reports",
    )
    eml = b"""From: sender@example.test
To: analyst@example.test
Subject: Verified test
Received: from mx.example.test by mail.example.test
Authentication-Results: mail.example.test; dkim=pass
Content-Type: text/plain

Visit https://evil.test/login
"""

    result = service.investigate(eml, "phishtank-match.eml")
    finding = session.scalar(select(Finding).where(Finding.case_id == result["id"], Finding.rule_id == "PT-001"))
    evidence = session.scalar(select(FindingEvidence).where(FindingEvidence.finding_id == finding.id))
    report_path = Path(result["analysis"]["report"]["content_reference"])
    report = json.loads(report_path.read_text(encoding="utf-8"))
    pdf_path = ReportService(session, tmp_path / "reports").write_pdf(report)

    assert result["verdict"] == "SUSPICIOUS"
    assert result["risk_score"] == 55
    assert result["severity"] == "HIGH"
    assert finding.rule_id == "PT-001"
    assert finding.category == "THREAT_INTELLIGENCE"
    assert finding.score_contribution == 25
    assert evidence.value == "https://evil.test/login"
    assert evidence.evidence_metadata["source"] == "phishtank"
    assert "PhishTank ID=98765" in evidence.evidence_metadata["limitations"]
    assert "verified=yes" in evidence.evidence_metadata["limitations"]
    assert "verification_time=2026-11-20T00:01:00Z" in evidence.evidence_metadata["limitations"]
    block_recommendations = [
        item
        for item in result["analysis"]["recommendations"]
        if item["action"] == "Block or quarantine the confirmed phishing URL"
    ]
    assert len(block_recommendations) == 1
    assert block_recommendations[0]["evidence_reference"] == {"rule_ids": ["PT-001"]}
    assert report["sections"]["threat_intelligence_findings"]["status"] == "available"
    assert report["sections"]["threat_intelligence_findings"]["data"][0]["evidence"][0]["reference"] == "https://evil.test/login"
    assert pdf_path.exists()
    assert pdf_path.read_bytes().startswith(b"%PDF")


def test_unmatched_phishtank_url_is_unknown_and_inconclusive(tmp_path):
    csv_path = tmp_path / "phishtank.csv"
    csv_path.write_text(
        "phish_id,url,verified,verification_time\n"
        "98765,https://evil.test/login,yes,2026-11-20T00:01:00Z\n",
        encoding="utf-8",
    )
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine, expire_on_commit=False)()
    provider = LocalProvider(csv_path=csv_path)
    service = InvestigationService(
        session,
        threat_intel=ThreatIntelService([provider]),
        explanation=ExplanationService([], FallbackExplanationProvider()),
        raw_root=tmp_path / "raw",
        report_root=tmp_path / "reports",
    )
    eml = b"""From: sender@example.test
To: analyst@example.test
Subject: Controlled unmatched URL
Date: Tue, 23 Sep 2026 10:00:00 +0000
Message-ID: <unmatched@example.test>
Received: from mx.example.test (192.0.2.10) by mail.example.test
Authentication-Results: mail.example.test; spf=pass; dkim=pass; dmarc=pass
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="negative-boundary"

--negative-boundary
Content-Type: text/plain

Please review https://example.test/resources/report.
--negative-boundary
Content-Type: application/octet-stream
Content-Disposition: attachment; filename="review.txt"
Content-Transfer-Encoding: base64

UmV2aWV3IGRvY3VtZW50
--negative-boundary--
"""

    result = service.investigate(eml, "unmatched-eml")
    local_results = [
        item
        for item in result["analysis"]["enrichment"]["providers"]
        if item["source"] == "local"
    ]
    stored_findings = session.scalars(
        select(Finding).where(Finding.case_id == result["id"])
    ).all()
    report = json.loads(
        Path(result["analysis"]["report"]["content_reference"]).read_text(
            encoding="utf-8"
        )
    )

    assert result["verdict"] == "INCONCLUSIVE"
    assert result["risk_score"] == 0
    assert result["severity"] == "LOW"
    assert result["analysis"]["findings"] == []
    assert all(finding.rule_id != "PT-001" for finding in stored_findings)
    assert local_results
    assert local_results[0]["status"] == "available"
    assert local_results[0]["result"] == {"verdict": "unknown", "matches": []}
    assert result["email"]["urls"][0]["value"] == "https://example.test/resources/report"
    assert result["email"]["received"]
    assert result["email"]["authentication_results"]
    assert result["email"]["attachments"][0]["filename"] == "review.txt"
    assert report["sections"]["case"]["data"]["verdict"] == "INCONCLUSIVE"