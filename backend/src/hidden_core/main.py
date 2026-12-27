from pathlib import Path
from contextlib import asynccontextmanager
import hashlib
import json
import os
import secrets
import httpx
import asyncio
import sqlite3
from starlette.middleware.base import BaseHTTPMiddleware

from fastapi import FastAPI, Header, HTTPException, Query
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from dataclasses import asdict

from hidden_core.admin_settings import AdminSettings, admin_settings_store
from hidden_core.audit import AuditChain
from hidden_core.alerts import AlertIn, alert_manager, notification_dispatcher
from hidden_core.alert_outbox import build_alert_outbox
from hidden_core.cache import MemoryCache, RedisCache, build_cache
from hidden_core.data_sources import DataSourceConfig, TechnicalEventIn, data_source_registry
from hidden_core.optimizer import OptimizationRequest, recommend
from hidden_core.models import EvaluationRequest, EvaluationResult
from hidden_core.policy import PolicyEngine
from hidden_core.risk import RiskAssessmentRequest, risk_engine, risk_store
from hidden_core.pep import PolicyEnforcementPoint, sign_decision
from hidden_core.workload_auth import workload_authenticator
from hidden_core.workload_ed25519 import Ed25519WorkloadAuthenticator, ed25519_is_required
from hidden_core.telemetry import TelemetryEventIn, telemetry_store
from hidden_core.freepool import free_pool, refresh_loop
from hidden_core.shield import ShieldHiddenCore, ShieldMiddleware
from hidden_core.resilience import RuntimeObservation, resilience_engine
from hidden_core.skills_runtime import (
    GhostSimulationRequest,
    SwitchPreflightRequest,
    preflight_switch,
    simulate_ghost,
)
from hidden_core.hidden_route import (
    RouteRuleSet,
    RouteSignal,
    hidden_route_engine,
    route_rule_store,
    route_event_store,
)

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Manage the periodic public model-catalogue refresh task."""
    task = asyncio.create_task(refresh_loop())
    app.state.freepool_task = task
    outbox = build_alert_outbox()
    app.state.alert_outbox = outbox
    alert_stop = asyncio.Event()
    alert_task = asyncio.create_task(outbox.run(notification_dispatcher, alert_stop)) if outbox else None
    app.state.alert_task = alert_task
    try:
        yield
    finally:
        alert_stop.set()
        if alert_task:
            await alert_task
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass


app = FastAPI(
    title="HIDDEN CORE",
    version="0.3.0",
    description="Independent AI security, risk and control plane",
    lifespan=lifespan,
)
policy_engine = PolicyEngine()
audit_chain = AuditChain()
shared_cache = build_cache()
shield_core = ShieldHiddenCore()
pep_engine = PolicyEnforcementPoint(policy_engine, risk_engine)
ed25519_workload_authenticator = Ed25519WorkloadAuthenticator(
    replay_store=workload_authenticator.replay_store
)


class PEPAuthorizationRequest(EvaluationRequest):
    risk: RiskAssessmentRequest | None = None



def _resolve_env_secret(reference: str | None) -> str | None:
    if not reference:
        return None
    if reference.startswith("env:"):
        value = os.getenv(reference[4:])
        if not value:
            raise ValueError(f"Secret reference is not configured: {reference}")
        return value
    raise ValueError("This deployment has no secret:// provider configured; use env: references")


def apply_runtime_settings(settings: AdminSettings) -> None:
    """Apply settings that have an implemented runtime adapter; fail before persisting otherwise."""
    global shared_cache
    if settings.cache.backend == "memory":
        candidate_cache = MemoryCache()
    else:
        redis_url = _resolve_env_secret(settings.cache.redis_secret_ref)
        candidate_cache = RedisCache(redis_url)
        try:
            candidate_cache.client.ping()
        except Exception as exc:
            raise RuntimeError("Redis backend is not reachable") from exc
    shared_cache = candidate_cache
    risk_engine.configure_thresholds(
        medium=settings.risk.medium_threshold,
        high=settings.risk.high_threshold,
        critical=settings.risk.critical_threshold,
    )


class RouteObservationMiddleware(BaseHTTPMiddleware):
    """Automatically observe API 5xx/429 responses and configured latency breaches.

    This is post-response detection, not a transparent proxy or a substitute for
    pre-execution PEP enforcement at the protected service boundary.
    """

    async def dispatch(self, request, call_next):
        started = asyncio.get_running_loop().time()
        response = await call_next(request)
        elapsed_ms = round((asyncio.get_running_loop().time() - started) * 1000)
        path = request.url.path
        if (
            not path.startswith("/v1/")
            or path.startswith("/v1/admin/")
            or path == "/v1/route/evaluate"
        ):
            return response

        agent_id = request.headers.get("x-hc-agent-id")
        status = response.status_code
        event_type = "api_error" if status >= 500 or status == 429 else None
        action = request.headers.get("x-hc-action", f"http.{request.method.lower()}")
        resource = request.headers.get("x-hc-resource", path)

        if event_type is None and agent_id:
            latency_signal = RouteSignal(
                subject=agent_id,
                action=action,
                resource=resource,
                event_type="latency",
                latency_ms=elapsed_ms,
            )
            if any(
                rule.trigger == "latency"
                and hidden_route_engine._matches(rule, latency_signal)
                for rule in route_rule_store.get().rules
            ):
                event_type = "latency"

        if agent_id and event_type:
            try:
                signal = RouteSignal(
                    subject=agent_id,
                    action=action,
                    resource=resource,
                    event_type=event_type,
                    api_status_code=status if event_type == "api_error" else None,
                    latency_ms=elapsed_ms,
                    error_code=f"HTTP_{status}" if event_type == "api_error" else None,
                )
                result = hidden_route_engine.evaluate(signal, pep=pep_engine)
                result["observation_source"] = "automatic_api_response"
                result["http_status_code"] = status
                result["observed_latency_ms"] = elapsed_ms
                route_event_store.add(result)
                audit_chain.append(
                    subject=agent_id,
                    action=f"route:{action}",
                    resource=resource,
                    decision=str(result["pep_decision"]),
                )
            except (TypeError, ValueError, RuntimeError):
                # Observation must never replace or alter the original API response.
                pass
        return response


class ApiAuthenticationMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        path = request.url.path
        if path.startswith("/v1/") and not path.startswith("/v1/admin/") and not request.headers.get("x-hc-agent-id"):
            token = os.getenv("HC_API_TOKEN")
            if not token:
                return JSONResponse(
                    status_code=503,
                    content={"detail": "API authentication is not configured"},
                )
            expected = f"Bearer {token}"
            supplied = request.headers.get("authorization", "")
            if not secrets.compare_digest(supplied, expected):
                return JSONResponse(status_code=401, content={"detail": "Invalid API credentials"})
        return await call_next(request)


app.add_middleware(ApiAuthenticationMiddleware)
app.add_middleware(ShieldMiddleware, shield=shield_core)
app.add_middleware(RouteObservationMiddleware)
apply_runtime_settings(admin_settings_store.get())


def require_admin(authorization: str | None) -> None:
    configured_token = os.getenv("HC_ADMIN_TOKEN")
    if not configured_token:
        raise HTTPException(status_code=503, detail="Admin authentication is not configured")
    expected = f"Bearer {configured_token}"
    if not authorization or not secrets.compare_digest(authorization, expected):
        raise HTTPException(status_code=401, detail="Invalid administrator credentials")


@app.get("/v1/admin/shield")
def shield_status(authorization: str | None = Header(default=None)) -> dict[str, object]:
    require_admin(authorization)
    from hidden_core.shield import _agent_credentials
    return {
        "active": True,
        "rate_limit": shield_core.limit,
        "window_seconds": shield_core.window_seconds,
        "provisioned_agent_count": len(_agent_credentials()),
        "checks": ["agent_credentials", "suspicious_path_patterns", "method_allowlist", "rate_limit", "security_headers", "cookie_hardening"],
        "content_inspection": False,
        "memory_max_events": telemetry_store.max_events,
        "memory_cache_max_entries": getattr(shared_cache, "max_entries", None),
        "browser_cache_ttl_seconds": max(0, min(86400, int(os.getenv("HC_BROWSER_CACHE_TTL_SECONDS", "300")))),
        "blocked_agent_count": len([item for item in os.getenv("HC_BLOCKED_AGENT_IDS", "").split(",") if item.strip()]),
    }


@app.get("/v1/admin/resilience")
def resilience_status(authorization: str | None = Header(default=None)) -> dict[str, object]:
    require_admin(authorization)
    return resilience_engine.snapshot()


@app.post("/v1/resilience/observe")
def observe_runtime(observation: RuntimeObservation) -> dict[str, object]:
    """Ingest technical resource/agent health metadata; no business payloads."""
    return resilience_engine.observe(observation)


@app.get("/v1/admin/freepool")
async def get_freepool(authorization: str | None = Header(default=None)) -> dict[str, object]:
    require_admin(authorization)
    return free_pool.snapshot()


@app.post("/v1/admin/freepool/refresh")
async def refresh_freepool(authorization: str | None = Header(default=None)) -> dict[str, object]:
    require_admin(authorization)
    return await free_pool.refresh()


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "hidden-core"}


@app.get("/admin", include_in_schema=False)
def admin_page():
    return FileResponse(Path(__file__).parent / "static" / "admin.html")


@app.get("/freepool", include_in_schema=False)
def freepool_page():
    """Dedicated HTML page for the free-model catalogue."""
    return FileResponse(Path(__file__).parent / "static" / "freepool.html")


@app.get("/v1/admin/overview")
def admin_overview(authorization: str | None = Header(default=None)) -> dict[str, object]:
    require_admin(authorization)
    cache_stats = getattr(shared_cache, "stats", None)
    return {
        "telemetry": telemetry_store.summary(),
        "risk": risk_store.summary(),
        "alerts": len(alert_manager.list(500)),
        "data_sources": len(data_source_registry.list_sources()),
        "services": {
            "api": "online",
            "cache": (cache_stats().get("backend", "unknown") if callable(cache_stats) else type(shared_cache).__name__),
            "settings": "file-backed",
            "model_adapter": "not_implemented",
            "database_adapter": "not_implemented",
        },
    }


@app.get("/v1/admin/route-events")
def get_route_events(
    limit: int = Query(default=100, ge=1, le=1000),
    authorization: str | None = Header(default=None),
) -> list[dict[str, object]]:
    require_admin(authorization)
    return route_event_store.list(limit)


@app.get("/v1/admin/route-rules")
def get_route_rules(authorization: str | None = Header(default=None)) -> dict[str, object]:
    require_admin(authorization)
    return route_rule_store.get().model_dump(mode="json")


@app.put("/v1/admin/route-rules")
def put_route_rules(
    rules: RouteRuleSet,
    authorization: str | None = Header(default=None),
) -> dict[str, object]:
    require_admin(authorization)
    try:
        return route_rule_store.replace(rules).model_dump(mode="json")
    except (OSError, ValueError) as exc:
        raise HTTPException(status_code=503, detail="Route rules could not be persisted") from exc


@app.get("/v1/admin/settings")
def get_admin_settings(authorization: str | None = Header(default=None)) -> dict[str, object]:
    require_admin(authorization)
    return admin_settings_store.get().model_dump(mode="json")


@app.post("/v1/admin/openrouter/test")
def test_openrouter_connection(authorization: str | None = Header(default=None)) -> dict[str, object]:
    """Validate OpenRouter credentials without sending prompts or business data."""
    require_admin(authorization)
    key = os.getenv("OPENROUTER_API_KEY")
    if not key:
        raise HTTPException(status_code=503, detail="OPENROUTER_API_KEY is not configured on the server")
    try:
        response = httpx.get("https://openrouter.ai/api/v1/key", headers={"Authorization": f"Bearer {key}"}, timeout=10.0)
    except httpx.RequestError as exc:
        raise HTTPException(status_code=502, detail="Could not reach OpenRouter") from exc
    if response.status_code == 401:
        raise HTTPException(status_code=401, detail="OpenRouter rejected the configured API key")
    if response.status_code == 429:
        raise HTTPException(status_code=429, detail="OpenRouter rate limit reached while validating the key")
    if response.status_code >= 400:
        raise HTTPException(status_code=502, detail=f"OpenRouter key validation failed (HTTP {response.status_code})")
    payload = response.json().get("data", {})
    return {"valid": True, "label": payload.get("label"), "usage": payload.get("usage"), "limit": payload.get("limit"), "limit_remaining": payload.get("limit_remaining"), "limit_reset": payload.get("limit_reset")}

@app.put("/v1/admin/settings")
def put_admin_settings(
    settings: AdminSettings,
    authorization: str | None = Header(default=None),
) -> dict[str, object]:
    require_admin(authorization)
    risk = settings.risk
    if not (risk.medium_threshold < risk.high_threshold < risk.critical_threshold):
        raise HTTPException(
            status_code=422,
            detail="Risk thresholds must satisfy medium < high < critical",
        )
    try:
        # Validate and initialize live adapters before committing the new configuration.
        apply_runtime_settings(settings)
        return admin_settings_store.update(settings).model_dump(mode="json")
    except (OSError, RuntimeError, ValueError) as exc:
        raise HTTPException(status_code=503, detail=f"Runtime configuration could not be applied: {exc}") from exc


@app.post("/v1/pep/authorize")
def authorize_protected_operation(
    request: PEPAuthorizationRequest,
    x_hc_agent_id: str = Header(),
    x_hc_timestamp: str = Header(),
    x_hc_nonce: str = Header(),
    x_hc_signature: str = Header(),
    x_hc_signature_algorithm: str = Header(default="hmac-sha256"),
    x_hc_key_id: str | None = Header(default=None),
) -> dict[str, object]:
    """Return a short-lived signed policy decision for a downstream PEP."""
    if request.subject != x_hc_agent_id:
        raise HTTPException(status_code=403, detail="Workload subject does not match authenticated agent")
    if request.risk is not None and (
        request.risk.agent_id != x_hc_agent_id
        or request.risk.action != request.action
        or request.risk.resource != request.resource
    ):
        raise HTTPException(status_code=422, detail="Risk metadata must match the authenticated operation")

    signing_key = os.getenv("HC_PEP_SIGNING_KEY", "")
    decision_algorithm = os.getenv("HC_PEP_DECISION_ALGORITHM", "hmac-sha256").strip().lower()
    decision_private_key = os.getenv("HC_PEP_ED25519_PRIVATE_KEY", "").strip()
    decision_key_id = os.getenv("HC_PEP_ED25519_KEY_ID", "").strip()
    if decision_algorithm == "hmac-sha256" and len(signing_key.encode()) < 32:
        raise HTTPException(status_code=503, detail="HC_PEP_SIGNING_KEY must be configured with at least 32 bytes")
    if decision_algorithm == "ed25519" and (not decision_private_key or not decision_key_id):
        raise HTTPException(status_code=503, detail="Ed25519 decision private key and key ID must be configured")
    if decision_algorithm not in {"hmac-sha256", "ed25519"}:
        raise HTTPException(status_code=503, detail="Unsupported PEP decision signature algorithm")
    payload = request.model_dump(mode="json")
    request_id = x_hc_nonce
    request_digest = hashlib.sha256(
        json.dumps(
            payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
    ).hexdigest()
    policy_version = os.getenv("HC_POLICY_VERSION", "policy-v1").strip() or "policy-v1"
    try:
        if x_hc_signature_algorithm == "hmac-sha256":
            if ed25519_is_required(x_hc_agent_id):
                raise HTTPException(status_code=401, detail="ed25519_signature_required")
            valid, reason = workload_authenticator.verify(
                agent_id=x_hc_agent_id,
                method="POST",
                path="/v1/pep/authorize",
                timestamp=x_hc_timestamp,
                nonce=x_hc_nonce,
                signature=x_hc_signature,
                payload=payload,
            )
        elif x_hc_signature_algorithm == "ed25519":
            if not x_hc_key_id:
                raise HTTPException(status_code=401, detail="missing_workload_key_id")
            valid, reason = ed25519_workload_authenticator.verify(
                agent_id=x_hc_agent_id,
                key_id=x_hc_key_id,
                method="POST",
                path="/v1/pep/authorize",
                timestamp=x_hc_timestamp,
                nonce=x_hc_nonce,
                signature=x_hc_signature,
                payload=payload,
            )
        else:
            raise HTTPException(status_code=400, detail="unsupported_workload_signature_algorithm")
    except (RuntimeError, TypeError) as exc:
        raise HTTPException(
            status_code=503, detail="Workload identity registry is misconfigured"
        ) from exc
    if not valid:
        raise HTTPException(status_code=401, detail=reason)

    result = pep_engine.evaluate(
        subject=request.subject,
        action=request.action,
        resource=request.resource,
        context=request.context,
        risk=request.risk,
    )
    try:
        permit = sign_decision(
            secret=signing_key if decision_algorithm == "hmac-sha256" else None,
            subject=request.subject,
            action=request.action,
            resource=request.resource,
            decision=result.decision,
            reason=result.reason,
            policy_id=result.policy_id,
            ttl_seconds=15,
            algorithm=decision_algorithm,
            ed25519_private_key=decision_private_key or None,
            key_id=decision_key_id or None,
            request_id=request_id,
            request_digest=request_digest,
            policy_version=policy_version,
        )
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=503, detail="PEP decision signing configuration is invalid") from exc
    audit_chain.append(
        subject=request.subject,
        action=request.action,
        resource=request.resource,
        decision=result.decision,
    )
    return asdict(permit)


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


@app.post("/v1/route/evaluate")
def evaluate_route(
    signal: RouteSignal,
    x_hc_agent_id: str = Header(),
) -> dict[str, object]:
    """Evaluate a technical routing signal and return a non-executing enforcement plan."""
    if signal.subject != x_hc_agent_id:
        raise HTTPException(status_code=403, detail="Route subject does not match authenticated agent")
    result = hidden_route_engine.evaluate(signal, pep=pep_engine)
    route_event_store.add(result)
    audit_chain.append(
        subject=signal.subject,
        action=f"route:{signal.action}",
        resource=signal.resource,
        decision=str(result["pep_decision"]),
    )
    return result


@app.post("/v1/skills/ghost/simulate")
def ghost_skill_simulate(
    request: GhostSimulationRequest,
    x_hc_agent_id: str = Header(),
) -> dict[str, object]:
    """Run a read-only policy/risk/resilience simulation; never execute the action."""
    if request.subject != x_hc_agent_id:
        raise HTTPException(status_code=403, detail="Skill subject does not match authenticated agent")
    return simulate_ghost(
        request,
        policy_engine=policy_engine,
        risk_engine=risk_engine,
        resilience_engine=resilience_engine,
    )


@app.post("/v1/skills/switch/preflight")
def switch_skill_preflight(
    request: SwitchPreflightRequest,
    x_hc_agent_id: str = Header(),
) -> dict[str, object]:
    """Run a policy-aware failover preflight; live switching is not supported."""
    if request.subject != x_hc_agent_id:
        raise HTTPException(status_code=403, detail="Skill subject does not match authenticated agent")
    return preflight_switch(
        request,
        policy_engine=policy_engine,
        risk_engine=risk_engine,
        resilience_engine=resilience_engine,
    )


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


@app.post("/v1/alerts")
async def create_alert(request: AlertIn) -> dict[str, object]:
    record, created = alert_manager.create(request)
    if created:
        outbox = getattr(app.state, "alert_outbox", None)
        if outbox is not None:
            try:
                await asyncio.to_thread(outbox.enqueue, record)
            except (OSError, sqlite3.Error) as exc:
                raise HTTPException(status_code=503, detail="Alert could not be durably queued") from exc
        else:
            record = alert_manager.update(record.alert_id, await notification_dispatcher.dispatch(record)) or record
    return {"created": created, "queued": bool(created and getattr(app.state, "alert_outbox", None)), "alert": record.model_dump(mode="json")}


@app.get("/v1/alerts")
def list_alerts(limit: int = Query(default=100, ge=1, le=500)) -> list[dict[str, object]]:
    outbox = getattr(app.state, "alert_outbox", None)
    if outbox is not None:
        return outbox.list(limit)
    return [item.model_dump(mode="json") for item in alert_manager.list(limit)]

@app.get("/v1/admin/alerts/outbox")
def alert_outbox_status(authorization: str | None = Header(default=None)) -> dict[str, object]:
    require_admin(authorization)
    outbox = getattr(app.state, "alert_outbox", None)
    if outbox is None:
        return {"enabled": False, "counts": {}}
    return {"enabled": True, "counts": outbox.stats()}



@app.post("/v1/optimizer/recommend")
def optimize_model_cost(request: OptimizationRequest) -> dict[str, object]:
    import hashlib
    key = "optimizer:" + hashlib.sha256(request.model_dump_json().encode()).hexdigest()
    cached = shared_cache.get_json(key)
    if cached is not None:
        return cached
    result = recommend(request).model_dump(mode="json")
    shared_cache.set_json(key, result, ttl_seconds=60)
    return result


@app.post("/v1/data/sources")
def register_data_source(request: DataSourceConfig) -> dict[str, object]:
    try:
        return data_source_registry.register(request).model_dump(mode="json")
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.get("/v1/data/sources")
def list_data_sources() -> list[dict[str, object]]:
    return [item.model_dump(mode="json") for item in data_source_registry.list_sources()]


@app.post("/v1/data/events")
def ingest_data_event(request: TechnicalEventIn) -> dict[str, object]:
    try:
        return data_source_registry.ingest(request).model_dump(mode="json")
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.get("/v1/data/events")
def list_data_events(limit: int = Query(default=100, ge=1, le=500)) -> list[dict[str, object]]:
    return [item.model_dump(mode="json") for item in data_source_registry.list_events(limit)]


@app.get("/v1/cache/status")
def cache_status() -> dict[str, object]:
    stats = getattr(shared_cache, "stats", None)
    return stats() if callable(stats) else {"backend": type(shared_cache).__name__}


@app.get("/v1/audit/verify")
def verify_audit() -> dict[str, bool]:
    return {"valid": audit_chain.verify()}


@app.get("/v1/audit/events")
def audit_events() -> list[dict[str, object]]:
    return audit_chain.list_events()


STATIC_DIR = Path(__file__).parent / "static"
if STATIC_DIR.is_dir():
    app.mount("/", StaticFiles(directory=STATIC_DIR, html=True), name="dashboard")
