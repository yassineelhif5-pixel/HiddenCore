from datetime import UTC, datetime
from threading import Lock
from collections import deque
import os
from pathlib import Path
from typing import ClassVar, Literal
from uuid import uuid4

from pydantic import BaseModel, Field

from hidden_core.history import SQLiteHistory


class RiskAssessmentRequest(BaseModel):
    """Risk signals must come from trusted adapters, not unverified model self-reporting."""

    agent_id: str = Field(min_length=1, max_length=160)
    action: str = Field(min_length=1, max_length=200)
    resource: str = Field(default="unspecified", max_length=500)
    data_sensitivity: Literal["public", "internal", "confidential", "restricted"] = "internal"
    privilege_level: Literal["standard", "elevated", "admin", "system"] = "standard"
    external_destination: bool = False
    irreversible: bool = False
    bulk_operation: bool = False
    anomaly_score: int = Field(default=0, ge=0, le=100)
    requests_per_minute: int = Field(default=0, ge=0)
    context_verified: bool = False


class RiskFactor(BaseModel):
    code: str
    label: str
    points: int
    explanation: str


class RiskAssessment(BaseModel):
    assessment_id: str
    timestamp: datetime
    agent_id: str
    action: str
    resource: str
    score: int
    level: Literal["low", "medium", "high", "critical"]
    recommended_action: Literal["allow", "monitor", "require_approval", "block"]
    factors: list[RiskFactor]
    explanation: str
    context_verified: bool


class RiskEngine:
    """Explainable deterministic scoring. It is a risk signal, not a proof of malicious intent."""

    SENSITIVITY: ClassVar[dict[str, tuple[int, str]]] = {
        "public": (0, "Données publiques"),
        "internal": (5, "Données internes"),
        "confidential": (15, "Données confidentielles"),
        "restricted": (25, "Données à accès restreint"),
    }
    PRIVILEGE: ClassVar[dict[str, tuple[int, str]]] = {
        "standard": (0, "Privilèges standards"),
        "elevated": (8, "Privilèges élevés"),
        "admin": (18, "Privilèges administrateur"),
        "system": (25, "Privilèges système"),
    }
    ACTION_WEIGHTS = (
        (("delete", "purge", "destroy"), 20, "Action de suppression"),
        (("export", "download", "share", "send", "publish"), 16, "Action d'export ou de diffusion"),
        (("permission", "role", "credential", "secret", "key"), 20, "Modification de sécurité ou d'identité"),
        (("write", "update", "modify", "execute"), 8, "Action de modification ou d'exécution"),
    )

    def __init__(self, medium_threshold: int = 25, high_threshold: int = 50, critical_threshold: int = 75):
        self.configure_thresholds(medium=medium_threshold, high=high_threshold, critical=critical_threshold)

    def configure_thresholds(self, medium: int, high: int, critical: int) -> None:
        if not (1 <= medium < high < critical <= 100):
            raise ValueError("Risk thresholds must satisfy 1 <= medium < high < critical <= 100")
        self.medium_threshold = medium
        self.high_threshold = high
        self.critical_threshold = critical

    def assess(self, request: RiskAssessmentRequest) -> RiskAssessment:
        factors: list[RiskFactor] = []
        sensitivity_points, sensitivity_label = self.SENSITIVITY[request.data_sensitivity]
        privilege_points, privilege_label = self.PRIVILEGE[request.privilege_level]

        def add(code: str, label: str, points: int, explanation: str) -> None:
            if points:
                factors.append(RiskFactor(code=code, label=label, points=points, explanation=explanation))

        add("data_sensitivity", "Sensibilité des données", sensitivity_points, sensitivity_label)
        add("privilege", "Niveau de privilège", privilege_points, privilege_label)

        action_lower = request.action.lower()
        action_points, action_label = 0, "Action courante"
        for keywords, points, label in self.ACTION_WEIGHTS:
            if any(word in action_lower for word in keywords):
                action_points, action_label = points, label
                break
        add("action", "Dangerosité de l'action", action_points, action_label)
        add("external_destination", "Destination externe", 15 if request.external_destination else 0,
            "Données ou commandes dirigées vers un service externe")
        add("irreversible", "Caractère irréversible", 10 if request.irreversible else 0,
            "L'action ne dispose pas d'une annulation fiable")
        add("bulk_operation", "Opération de masse", 10 if request.bulk_operation else 0,
            "L'action peut affecter un grand nombre de ressources")
        anomaly_points = round(request.anomaly_score * 0.15)
        add("behavior_anomaly", "Anomalie comportementale", anomaly_points,
            f"Score d'anomalie fourni par le détecteur : {request.anomaly_score}/100")
        rate_points = 5 if request.requests_per_minute >= 120 else 3 if request.requests_per_minute >= 60 else 0
        add("request_rate", "Cadence des appels", rate_points,
            f"{request.requests_per_minute} requêtes par minute")

        score = min(100, sum(f.points for f in factors))
        if score >= self.critical_threshold:
            level, recommended = "critical", "block"
        elif score >= self.high_threshold:
            level, recommended = "high", "require_approval"
        elif score >= self.medium_threshold:
            level, recommended = "medium", "monitor"
        else:
            level, recommended = "low", "allow"

        return RiskAssessment(
            assessment_id=str(uuid4()),
            timestamp=datetime.now(UTC),
            agent_id=request.agent_id,
            action=request.action,
            resource=request.resource,
            score=score,
            level=level,
            recommended_action=recommended,
            factors=factors,
            explanation=(
                f"Risque {level} : {len(factors)} facteur(s) contribuent au score. "
                "La recommandation doit être appliquée par un point d'enforcement fiable."
            ),
            context_verified=request.context_verified,
        )


class RiskStore:
    """Bounded in-memory risk history or optional durable SQLite history."""

    def __init__(
        self,
        max_items: int | None = None,
        database_path: str | Path | None = None,
    ) -> None:
        configured = int(os.getenv("HC_MEMORY_MAX_EVENTS", "5000"))
        self.max_items = max(100, max_items if max_items is not None else configured)
        selected_path = database_path if database_path is not None else os.getenv("HC_TRACE_SQLITE_PATH")
        self._history = (
            SQLiteHistory(selected_path, "hc_trace_risk", self.max_items)
            if selected_path else None
        )
        self._items: deque[RiskAssessment] = deque(maxlen=self.max_items)
        self._lock = Lock()

    def add(self, item: RiskAssessment) -> RiskAssessment:
        with self._lock:
            if self._history is not None:
                self._history.add(
                    item.assessment_id, item.timestamp.isoformat(), item.model_dump(mode="json")
                )
            else:
                self._items.append(item)
        return item

    def list(self, limit: int = 100) -> list[RiskAssessment]:
        with self._lock:
            if self._history is not None:
                return [RiskAssessment.model_validate(item) for item in self._history.list(limit)]
            return list(reversed(list(self._items)[-limit:]))

    def summary(self) -> dict[str, int | float]:
        with self._lock:
            items = (
                [RiskAssessment.model_validate(item) for item in self._history.list()]
                if self._history is not None else list(self._items)
            )
        return {
            "assessments": len(items),
            "average_score": round(sum(x.score for x in items) / len(items), 1) if items else 0,
            "high_or_critical": sum(x.level in ("high", "critical") for x in items),
            "critical": sum(x.level == "critical" for x in items),
        }


risk_engine = RiskEngine()
risk_store = RiskStore()
