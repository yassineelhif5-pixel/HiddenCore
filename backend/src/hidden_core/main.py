from pathlib import Path

from fastapi import FastAPI, Query
from fastapi.staticfiles import StaticFiles

from hidden_core.audit import AuditChain
from hidden_core.models import EvaluationRequest, EvaluationResult
from hidden_core.policy import PolicyEngine
from hidden_core.risk import RiskAssessmentRequest, risk_engine, risk_store
from hidden_core.telemetry import TelemetryEventIn, telemetry_store

app = FastAPI(
    title="HIDDEN CORE",
    version="0.3.0",
    description="Independent AI security, risk and control plane",
)
policy_engine = PolicyEngine()
audit_chain = AuditChain()


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "hidden-core"}


@app.post("/v1/policies/evaluate", response_model=EvaluationResult)
def evaluate_policy(request: EvaluationRequest) -> EvaluationResult:
    decision, reason, policy_id = policy_engine.evaluate(
        request.subject,
        request.action,
        request.resource,
        request.context,
    )
    audit_chain.append(
        subject=request.subject,
        action=request.action,
        resource=request.resource,
        decision=decision,
    )
    telemetry_store.ingest(
        TelemetryEventIn(
            agent_id=request.subject,
            action=request.action,
            resource=request.resource,
            decision=decision,
            enforcement="not_observed",
            details=reason,
        )
    )
    return EvaluationResult(decision=decision, reason=reason, policy_id=policy_id)


@app.post("/v1/risk/assess")
def assess_risk(request: RiskAssessmentRequest) -> dict[str, object]:
    """Score a proposed operation before execution; enforcement remains at the trusted PEP."""
    result = risk_store.add(risk_engine.assess(request))
    return result.model_dump(mode="json")


@app.get("/v1/risk/events")
def risk_events(limit: int = Query(default=100, ge=1, le=1000)) -> list[dict[str, object]]:
    return [item.model_dump(mode="json") for item in risk_store.list(limit)]


@app.get("/v1/risk/summary")
def risk_summary() -> dict[str, int | float]:
    return risk_store.summary()


@app.post("/v1/telemetry/events")
def ingest_telemetry(event: TelemetryEventIn) -> dict[str, object]:
    """Accept an event from a trusted runtime adapter or LLM usage collector."""
    return telemetry_store.ingest(event).model_dump(mode="json")


@app.get("/v1/telemetry/events")
def list_telemetry_events(limit: int = Query(default=100, ge=1, le=1000)) -> list[dict[str, object]]:
    return [event.model_dump(mode="json") for event in telemetry_store.list_events(limit)]


@app.get("/v1/telemetry/summary")
def telemetry_summary() -> dict[str, int | float]:
    return telemetry_store.summary()


@app.get("/v1/audit/verify")
def verify_audit() -> dict[str, bool]:
    return {"valid": audit_chain.verify()}


@app.get("/v1/audit/events")
def audit_events() -> list[dict[str, object]]:
    return audit_chain.list_events()


STATIC_DIR = Path(__file__).parent / "static"
if STATIC_DIR.is_dir():
    app.mount("/", StaticFiles(directory=STATIC_DIR, html=True), name="dashboard")
