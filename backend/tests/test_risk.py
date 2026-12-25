from hidden_core.risk import RiskAssessmentRequest, RiskEngine


def test_low_risk_read_operation():
    result = RiskEngine().assess(
        RiskAssessmentRequest(agent_id="agent:reader", action="document.read")
    )
    assert result.score == 5
    assert result.level == "low"
    assert result.recommended_action == "allow"


def test_restricted_admin_export_to_external_is_critical():
    result = RiskEngine().assess(
        RiskAssessmentRequest(
            agent_id="agent:exporter",
            action="document.export",
            data_sensitivity="restricted",
            privilege_level="admin",
            external_destination=True,
            irreversible=True,
            bulk_operation=True,
            anomaly_score=100,
            requests_per_minute=150,
            context_verified=True,
        )
    )
    assert result.score == 100
    assert result.level == "critical"
    assert result.recommended_action == "block"
    assert len(result.factors) >= 6


def test_high_risk_recommends_human_approval():
    result = RiskEngine().assess(
        RiskAssessmentRequest(
            agent_id="agent:finance",
            action="document.export",
            data_sensitivity="confidential",
            external_destination=True,
            bulk_operation=True,
        )
    )
    assert result.level == "high"
    assert result.recommended_action == "require_approval"


def test_medium_risk_recommends_monitoring():
    result = RiskEngine().assess(
        RiskAssessmentRequest(
            agent_id="agent:reader",
            action="document.read",
            data_sensitivity="confidential",
            anomaly_score=70,
        )
    )
    assert result.level == "medium"
    assert result.recommended_action == "monitor"



def test_custom_thresholds_are_used_by_risk_engine():
    engine = RiskEngine(medium_threshold=30, high_threshold=60, critical_threshold=90)
    result = engine.assess(
        RiskAssessmentRequest(
            agent_id="agent:threshold",
            action="document.read",
            data_sensitivity="confidential",
            anomaly_score=100,
        )
    )
    assert result.score == 30
    assert result.level == "medium"
    assert result.recommended_action == "monitor"
