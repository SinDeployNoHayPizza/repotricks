"""AI analysis engine powered by LiteLLM.

Wraps ``litellm.completion()`` to send findings to a configurable LLM
provider and returns structured verdicts.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from repotricks.ai.prompts import build_analysis_prompt
from repotricks.models.finding import AIVerdict, Finding

logger = logging.getLogger("repotricks.ai")

# Default provider and model — user can override via env or config
_DEFAULT_PROVIDER = "openai"
_DEFAULT_MODEL = "openai/gpt-4o"

# ── Configuration helpers ──────────────────────────────────────────────


def _resolve_model(provider: str | None, model: str | None) -> str:
    """Resolve the model string from provider hint + explicit model.

    Priority:
      1. Explicit *model* parameter
      2. ``REPOTRICKS_AI_MODEL`` env var
      3. *provider* + heuristic default
      4. ``_DEFAULT_MODEL``
    """
    import os

    if model:
        return model

    env_model = os.environ.get("REPOTRICKS_AI_MODEL")
    if env_model:
        return env_model

    if provider:
        heuristic = {
            "openai": "openai/gpt-4o",
            "anthropic": "anthropic/claude-sonnet-4-20250514",
            "gemini": "gemini/gemini-2.5-pro",
            "google": "gemini/gemini-2.5-pro",
            "nvidia": "nvidia/nemotron-4-340b-instruct",
        }
        return heuristic.get(provider.lower(), f"{provider}/default")

    return _DEFAULT_MODEL


def _resolve_api_key(provider: str | None) -> str | None:
    """Return the API key for the given provider.

    Checks ``REPOTRICKS_AI_KEY`` first (provider-agnostic), then
    provider-specific env vars (``OPENAI_API_KEY``, ``ANTHROPIC_API_KEY``,
    etc.).
    """
    import os

    key = os.environ.get("REPOTRICKS_AI_KEY")
    if key:
        return key

    # Provider-specific fallbacks
    provider_vars = {
        "openai": "OPENAI_API_KEY",
        "anthropic": "ANTHROPIC_API_KEY",
        "gemini": "GEMINI_API_KEY",
        "google": "GEMINI_API_KEY",
        "nvidia": "NVIDIA_API_KEY",
    }
    var_name = provider_vars.get(provider.lower() if provider else "")
    if var_name:
        return os.environ.get(var_name)

    return None


# ── Error types ────────────────────────────────────────────────────────


class AIError(Exception):
    """Raised when the AI analysis fails (network, auth, parsing, etc.)."""


# ── Engine ─────────────────────────────────────────────────────────────


class AIEngine:
    """LiteLLM-powered analysis engine for scan findings.

    Example usage::

        engine = AIEngine(provider="openai", model="openai/gpt-4o")
        findings = engine.analyze_findings(raw_findings)
    """

    def __init__(
        self,
        provider: str | None = None,
        model: str | None = None,
        api_key: str | None = None,
        timeout: int = 60,
    ) -> None:
        self.provider = provider or _DEFAULT_PROVIDER
        self.model = _resolve_model(provider, model)
        self.api_key = api_key or _resolve_api_key(provider)
        self.timeout = timeout

        if not self.api_key:
            logger.warning(
                "No API key found — set REPOTRICKS_AI_KEY or a "
                "provider-specific env var (OPENAI_API_KEY, etc.)"
            )

        logger.debug(
            "AIEngine(provider=%s, model=%s, key_set=%s)",
            self.provider,
            self.model,
            bool(self.api_key),
        )

    # ── Public API ─────────────────────────────────────────────────

    def analyze_findings(self, findings: list[Finding]) -> list[Finding]:
        """Send *findings* to the LLM and return enriched copies.

        Each finding's ``ai_verdict`` and ``ai_explanation`` are updated
        based on the LLM response.  Findings that the LLM dismisses are
        *not* removed — they are marked ``DISMISSED`` so the caller can
        decide how to handle them (e.g. hide in terminal output, keep in
        JSON).

        Parameters
        ----------
        findings:
            List of ``Finding`` objects from the static detectors.

        Returns
        -------
            The same list of findings, each enriched with AI verdict data.

        Raises
        ------
        AIError
            If the LLM call fails or the response cannot be parsed.
        """
        if not findings:
            return findings

        if not self.api_key:
            logger.warning("Skipping AI analysis — no API key configured.")
            return findings

        # 1. Convert findings to plain dicts for the prompt
        finding_dicts = [
            {
                "rule_id": f.rule_id,
                "severity": f.severity.value,
                "name": f.name,
                "description": f.description,
                "file": str(f.file),
                "line": f.line,
                "match": f.match,
                "context": f.context,
            }
            for f in findings
        ]

        # 2. Build messages and call the LLM
        messages = build_analysis_prompt(finding_dicts)
        raw = self._call_llm(messages)

        # 3. Parse verdicts and apply them
        verdicts = self._parse_verdicts(raw, len(findings))
        self._apply_verdicts(findings, verdicts)

        return findings

    # ── Internal helpers ───────────────────────────────────────────

    def _call_llm(self, messages: list[dict]) -> str:
        """Call ``litellm.completion()`` and return the raw response text.

        Raises ``AIError`` on network/auth/rate-limit failures.
        """
        from litellm import completion

        kwargs: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "response_format": {"type": "json_object"},
            "temperature": 0.1,
            "max_tokens": 4096,
            "request_timeout": self.timeout,
        }

        if self.api_key:
            # LiteLLM auto-resolves the right key param by model prefix,
            # but we pass api_key explicitly when set.
            kwargs["api_key"] = self.api_key

        logger.debug("Calling litellm.completion(model=%s)", self.model)

        try:
            response = completion(**kwargs)
        except Exception as exc:
            raise AIError(
                f"LLM call failed (model={self.model}): {exc}"
            ) from exc

        # Extract text from the response
        try:
            text = response.choices[0].message.content  # type: ignore[union-attr]
        except (AttributeError, IndexError, TypeError) as exc:
            raise AIError(f"Unexpected LLM response structure: {exc}") from exc

        if not text:
            raise AIError("LLM returned an empty response")

        return text

    def _parse_verdicts(
        self, raw: str, expected_count: int
    ) -> dict[int, dict[str, Any]]:
        """Parse the LLM JSON response into ``{index: verdict_data}``.

        Verdict data keys:
          - verdict (str): 'confirmed' | 'dismissed' | 'uncertain'
          - confidence (float)
          - explanation (str)
          - techniques (list[str])
          - suggested_severity (str | None)
        """
        # Strip markdown fences if present
        text = raw.strip()
        if text.startswith("```"):
            # Remove ```json ... ``` or just ```
            first_newline = text.find("\n")
            if first_newline != -1:
                text = text[first_newline:].strip()
            if text.endswith("```"):
                text = text[:-3].strip()

        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise AIError(
                f"Failed to parse LLM response as JSON: {exc}\n"
                f"Raw response:\n{raw[:1000]}"
            ) from exc

        verdicts_raw = data.get("verdicts", [])
        if not isinstance(verdicts_raw, list):
            raise AIError(
                f"LLM response 'verdicts' is not a list: {type(verdicts_raw)}"
            )

        verdicts: dict[int, dict[str, Any]] = {}
        for entry in verdicts_raw:
            idx = entry.get("index")
            if not isinstance(idx, int):
                continue
            verdicts[idx] = {
                "verdict": entry.get("verdict", "uncertain"),
                "confidence": entry.get("confidence", 0.0),
                "explanation": entry.get("explanation", ""),
                "techniques": entry.get("techniques", []),
                "suggested_severity": entry.get("suggested_severity"),
            }

        logger.debug(
            "Parsed %d verdicts from LLM (expected %d)",
            len(verdicts),
            expected_count,
        )

        return verdicts

    def _apply_verdicts(
        self, findings: list[Finding], verdicts: dict[int, dict[str, Any]]
    ) -> None:
        """Apply parsed verdicts back onto *findings* in-place."""
        for idx, finding in enumerate(findings):
            v = verdicts.get(idx)
            if v is None:
                continue

            verdict_str = v.get("verdict", "uncertain").lower()

            # Map string to AIVerdict enum
            verdict_map: dict[str, AIVerdict] = {
                "confirmed": AIVerdict.CONFIRMED,
                "dismissed": AIVerdict.DISMISSED,
                "uncertain": AIVerdict.UNCERTAIN,
            }
            finding.ai_verdict = verdict_map.get(verdict_str, AIVerdict.UNCERTAIN)

            explanation_parts = [v.get("explanation", "")]
            techniques = v.get("techniques", [])
            if techniques:
                explanation_parts.append(
                    f"Techniques: {', '.join(techniques)}"
                )
            finding.ai_explanation = " | ".join(explanation_parts)

            # Optionally override severity
            suggested = v.get("suggested_severity")
            if suggested and suggested.lower() in (
                "critical",
                "high",
                "medium",
                "low",
                "info",
            ):
                from repotricks.models.finding import Severity

                finding.severity = Severity(suggested.lower())

        logger.debug("Applied %d AI verdicts to findings", len(verdicts))
