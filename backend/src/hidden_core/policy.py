from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class Policy:
    policy_id: str
    subject: str
    action: str
    resource_prefix: str
    effect: str


class PolicyEngine:
    """Deterministic prototype policy engine. Unmatched operations are denied."""

    def __init__(self, policies: list[Policy] | None = None) -> None:
        self._policies = (
            policies
            if policies is not None
            else [
                Policy(
                    "demo-internal-read",
                    "agent:invoice-reader",
                    "document.read",
                    "document:",
                    "allow",
                ),
                Policy(
                    "demo-block-delete",
                    "*",
                    "document.delete",
                    "document:",
                    "deny",
                ),
            ]
        )

    def evaluate(
        self,
        subject: str,
        action: str,
        resource: str,
        context: dict[str, Any],
    ) -> tuple[str, str, str | None]:
        del context  # Untrusted request context cannot grant permissions.
        for policy in self._policies:
            matches = (
                policy.subject in ("*", subject)
                and policy.action == action
                and resource.startswith(policy.resource_prefix)
            )
            if matches:
                if policy.effect == "allow":
                    return "allow", "Matched explicit policy", policy.policy_id
                return "deny", "Matched explicit deny policy", policy.policy_id
        return "deny", "No matching policy (default deny)", None
