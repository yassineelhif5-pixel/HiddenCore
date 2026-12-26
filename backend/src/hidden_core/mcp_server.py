"""Optional MCP stdio tools. Install hidden-core[mcp] and run hidden-core-mcp."""
from hidden_core.alerts import AlertIn,alert_manager
from hidden_core.optimizer import OptimizationRequest,recommend
from hidden_core.risk import RiskAssessmentRequest,risk_engine
from hidden_core.telemetry import TelemetryEventIn,telemetry_store
from hidden_core.policy import PolicyEngine
from hidden_core.resilience import ResilienceEngine
from hidden_core.skills_runtime import (
    GhostSimulationRequest,
    SwitchPreflightRequest,
    preflight_switch,
    simulate_ghost,
)
from hidden_core.risk import RiskAssessmentRequest
try: from mcp.server.fastmcp import FastMCP
except ImportError as exc: raise RuntimeError("Install hidden-core[mcp]") from exc
mcp=FastMCP("HIDDEN CORE")
skill_policy_engine = PolicyEngine()
skill_resilience_engine = ResilienceEngine()
@mcp.tool()
def assess_operation_risk(agent_id:str,action:str,resource:str="unspecified",data_sensitivity:str="internal",
    privilege_level:str="standard",external_destination:bool=False,irreversible:bool=False,
    bulk_operation:bool=False,anomaly_score:int=0,requests_per_minute:int=0)->dict:
    """Assess technical metadata; does not execute or block the requested operation."""
    req=RiskAssessmentRequest(agent_id=agent_id,action=action,resource=resource,data_sensitivity=data_sensitivity,
        privilege_level=privilege_level,external_destination=external_destination,irreversible=irreversible,
        bulk_operation=bulk_operation,anomaly_score=anomaly_score,requests_per_minute=requests_per_minute)
    return risk_engine.assess(req).model_dump(mode="json")
@mcp.tool()
def report_runtime_telemetry(agent_id:str,action:str,decision:str,model:str="unknown",
    input_tokens:int=0,output_tokens:int=0,cost_usd:float=0)->dict:
    """Record technical usage metadata only; never submit prompts or business payloads."""
    event=telemetry_store.ingest(TelemetryEventIn(agent_id=agent_id,action=action,decision=decision,
        model=model,input_tokens=input_tokens,output_tokens=output_tokens,cost_usd=cost_usd))
    return event.model_dump(mode="json")
@mcp.tool()
def recommend_model_cost(task_type:str,current_model_id:str,input_tokens:int,output_tokens:int,
    candidates:list[dict],minimum_quality:float=.8)->dict:
    """Compare declared model prices and constraints; recommendation only."""
    req=OptimizationRequest(task_type=task_type,current_model_id=current_model_id,input_tokens=input_tokens,
        output_tokens=output_tokens,minimum_quality=minimum_quality,candidates=candidates)
    return recommend(req).model_dump(mode="json")
@mcp.tool()
def ghost_simulate(
    subject: str,
    action: str,
    resource: str,
    context: dict | None = None,
    risk: dict | None = None,
    health_entity_id: str | None = None,
) -> dict:
    """Read-only /ghost simulation. Never executes or changes the requested action."""
    request = GhostSimulationRequest(
        subject=subject,
        action=action,
        resource=resource,
        context=context or {},
        risk=RiskAssessmentRequest(**risk) if risk else None,
        health_entity_id=health_entity_id,
    )
    return simulate_ghost(
        request,
        policy_engine=skill_policy_engine,
        risk_engine=risk_engine,
        resilience_engine=skill_resilience_engine,
    )


@mcp.tool()
def switch_preflight(
    subject: str,
    target_model_id: str,
    resource: str,
    optimization: dict,
    risk: dict,
    credential_reference: str | None = None,
    health_entity_id: str | None = None,
) -> dict:
    """Policy-aware /switch preflight. Returns dry-run only; never changes a live route."""
    request = SwitchPreflightRequest(
        subject=subject,
        target_model_id=target_model_id,
        resource=resource,
        optimization=OptimizationRequest(**optimization),
        risk=RiskAssessmentRequest(**risk),
        credential_reference=credential_reference,
        health_entity_id=health_entity_id,
    )
    return preflight_switch(
        request,
        policy_engine=skill_policy_engine,
        risk_engine=risk_engine,
        resilience_engine=skill_resilience_engine,
    )


@mcp.tool()
def raise_security_alert(source:str,event_type:str,severity:str,message:str,environment:str="unknown")->dict:
    """Create an alert; outbound delivery is configured by the operator."""
    item,created=alert_manager.create(AlertIn(source=source,event_type=event_type,severity=severity,
        message=message,environment=environment))
    return {"created":created,"alert":item.model_dump(mode="json")}
def main(): mcp.run(transport="stdio")
if __name__=="__main__": main()
