from fastapi import FastAPI

from hidden_core.audit import AuditChain
from hidden_core.models import EvaluationRequest, EvaluationResult
from hidden_core.policy import PolicyEngine

app = FastAPI(
    title="HIDDEN CORE",
    version="0.1.0",
    description="Experimental independent control layer",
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
    return EvaluationResult(decision=decision, reason=reason, policy_id=policy_id)


@app.get("/v1/audit/verify")
def verify_audit() -> dict[str, bool]:
    return {"valid": audit_chain.verify()}


@app.get("/v1/audit/events")
def audit_events() -> list[dict[str, object]]:
    return audit_chain.list_events()
