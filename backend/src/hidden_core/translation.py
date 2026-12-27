"""Explicitly opt-in DeepL translation for HIDDEN ROUTE communication plans.

Translation content is sent only to DeepL after route-plan checks and a separate PEP
authorization through GuardedHTTPClient. HIDDEN CORE receives technical metadata only.
"""
from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any


from hidden_core.adapter import GuardedHTTPClient


_SUPPORTED_ENDPOINTS = {
    "https://api-free.deepl.com",
    "https://api.deepl.com",
}
_LANGUAGE_PATTERN = re.compile(r"^[A-Za-z]{2,3}(?:-[A-Za-z0-9]{2,8})?$")


class TranslationError(RuntimeError):
    """Base error for explicit route translation failures."""


class TranslationDisabled(TranslationError):
    """Translation or external data egress has not been explicitly enabled."""


class TranslationPlanRejected(TranslationError):
    """The supplied HIDDEN ROUTE plan does not authorize translation."""


class TranslationProviderError(TranslationError):
    """The translation provider failed; provider response bodies are not exposed."""


@dataclass(frozen=True)
class TranslationResult:
    text: str
    source_language: str | None
    target_language: str
    provider: str = "deepl"


class DeepLTranslationAdapter:
    """Translate one natural-language message using a PEP-guarded DeepL request.

    Both feature enablement and data-egress approval are explicit constructor inputs.
    The HIDDEN ROUTE evaluator must also advertise an installed downstream adapter.
    """

    def __init__(
        self,
        *,
        guarded_client: GuardedHTTPClient,
        api_key: str,
        endpoint: str,
        enabled: bool = False,
        data_egress_approved: bool = False,
        max_characters: int = 30000,
    ) -> None:
        normalized_endpoint = endpoint.rstrip("/")
        if normalized_endpoint not in _SUPPORTED_ENDPOINTS:
            raise ValueError("Only official DeepL API endpoints are supported")
        if normalized_endpoint not in guarded_client.allowed_origins:
            raise ValueError("The DeepL endpoint must be included in the guarded HTTPS origin allowlist")
        if not api_key or len(api_key.strip()) < 16:
            raise ValueError("A valid DeepL API key is required")
        if max_characters < 1 or max_characters > 30000:
            raise ValueError("max_characters must be between 1 and 30000")
        self.guarded_client = guarded_client
        self.api_key = api_key.strip()
        self.endpoint = normalized_endpoint
        self.enabled = enabled
        self.data_egress_approved = data_egress_approved
        self.max_characters = max_characters

    def translate_signal(
        self,
        *,
        signal: Mapping[str, Any],
        text: str,
    ) -> TranslationResult:
        """Evaluate a technical HIDDEN ROUTE signal, then translate if eligible."""
        if not self.enabled or not self.data_egress_approved:
            raise TranslationDisabled(
                "Translation requires HC translation enablement and explicit data-egress approval"
            )
        route_plan = self.guarded_client.pep_client.evaluate_route(signal)
        return self.translate_route_message(route_plan=route_plan, text=text)

    def translate_route_message(
        self,
        *,
        route_plan: dict[str, Any],
        text: str,
        source_language: str | None = None,
    ) -> TranslationResult:
        """Translate only when HIDDEN ROUTE requested it and the plan is PEP-ALLOW."""
        if not self.enabled or not self.data_egress_approved:
            raise TranslationDisabled(
                "Translation requires HC translation enablement and explicit data-egress approval"
            )
        if (
            route_plan.get("engine") != "HIDDEN ROUTE"
            or route_plan.get("selected_action") != "translate_communication"
            or route_plan.get("pep_decision") != "allow"
        ):
            raise TranslationPlanRejected("HIDDEN ROUTE did not authorize a translation plan")

        translation = route_plan.get("translation")
        if not isinstance(translation, dict) or not translation.get("required"):
            raise TranslationPlanRejected("The route plan does not require translation")
        if translation.get("adapter_available") is not True:
            raise TranslationPlanRejected("HIDDEN ROUTE does not have a registered translation adapter")
        target_language = translation.get("target_language")
        resource = route_plan.get("resource")
        if not isinstance(target_language, str) or not _LANGUAGE_PATTERN.fullmatch(target_language):
            raise TranslationPlanRejected("The route plan has no valid target language")
        if not isinstance(resource, str) or not resource:
            raise TranslationPlanRejected("The route plan has no resource binding")

        return self._translate(
            text=text,
            target_language=target_language,
            source_language=source_language or translation.get("source_language"),
            resource=resource,
            route_id=str(route_plan.get("route_id", "")),
        )

    def _translate(
        self,
        *,
        text: str,
        target_language: str,
        source_language: str | None,
        resource: str,
        route_id: str,
    ) -> TranslationResult:
        if not isinstance(text, str) or not text.strip():
            raise ValueError("Only non-empty natural-language text can be translated")
        if len(text) > self.max_characters:
            raise ValueError("Message exceeds the configured translation character limit")
        if not _LANGUAGE_PATTERN.fullmatch(target_language):
            raise ValueError("Invalid target language code")
        if source_language is not None and (
            not isinstance(source_language, str)
            or not _LANGUAGE_PATTERN.fullmatch(source_language)
        ):
            raise ValueError("Invalid source language code")

        payload: dict[str, object] = {
            "text": [text],
            "target_lang": target_language.upper(),
            "preserve_formatting": True,
        }
        if source_language:
            payload["source_lang"] = source_language.upper()

        response = self.guarded_client.request(
            "POST",
            f"{self.endpoint}/v2/translate",
            action="communication.translate",
            resource=resource,
            headers={
                "Authorization": f"DeepL-Auth-Key {self.api_key}",
                "Content-Type": "application/json",
            },
            json=payload,
            context={"request_id": route_id[:128]} if route_id else None,
            idempotent=True,
        )
        if response.status_code < 200 or response.status_code >= 300:
            raise TranslationProviderError(
                f"DeepL translation request failed with HTTP {response.status_code}"
            )
        try:
            result = response.json()
            translations = result["translations"]
            if not isinstance(translations, list) or len(translations) != 1:
                raise ValueError("Unexpected translation count")
            translated_text = translations[0]["text"]
            detected_source = translations[0].get("detected_source_language")
        except (ValueError, KeyError, TypeError, IndexError) as exc:
            raise TranslationProviderError("DeepL returned an invalid translation response") from exc
        if not isinstance(translated_text, str) or not translated_text:
            raise TranslationProviderError("DeepL returned an empty translation")
        return TranslationResult(
            text=translated_text,
            source_language=(
                detected_source if isinstance(detected_source, str) else source_language
            ),
            target_language=target_language.upper(),
        )
