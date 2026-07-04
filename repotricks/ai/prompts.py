"""Structured prompts for AI-powered finding analysis.

Each prompt is designed to get deterministic, parseable JSON output from
any LiteLLM-supported provider (OpenAI, Anthropic, Google, NVIDIA).
"""

# ── System prompt ──────────────────────────────────────────────────────

SYSTEM_PROMPT = """You are a security code-review assistant specializing in Git hook
abuse, IDE task auto-execution, and supply-chain attack vectors.

Your job: analyze suspicious code snippets found by static detection rules
and return a structured verdict for each finding.

Rules:
1. Be conservative — confirm only when you have HIGH confidence the code
   is truly malicious (real payload, not a test fixture, not a benign admin
   script).
2. When in doubt, use "uncertain" with a clear explanation of what
   additional evidence would help resolve it.
3. If the snippet is clearly a test fixture or benign utility, use
   "dismissed" and explain why.
4. Output ONLY valid JSON matching the schema below. No markdown, no
   explanation outside the JSON."""

# ── Output schema instructions ─────────────────────────────────────────

OUTPUT_SCHEMA = """Respond with a JSON object with a single key "verdicts" that
is an array of verdict objects. Each verdict object MUST have:

  - "index" (int): the 0-based index of the finding in the input list
  - "verdict" (string): one of "confirmed", "dismissed", or "uncertain"
  - "confidence" (float): 0.0 to 1.0
  - "explanation" (string): 1-3 sentences explaining the reasoning
  - "techniques" (array of strings): MITRE-like technique labels,
    e.g. ["T1059 Command and Scripting Interpreter", "T1105 Ingress Tool Transfer"]
    Use an empty array if no specific technique applies.
  - "suggested_severity" (string or null): override severity if the static
    rule got it wrong — "critical", "high", "medium", "low", "info", or null

Example:
{
  "verdicts": [
    {
      "index": 0,
      "verdict": "confirmed",
      "confidence": 0.95,
      "explanation": "Base64-decoded content reveals a reverse shell connecting to 198.51.100.1:443.",
      "techniques": ["T1059 Command and Scripting Interpreter", "T1105 Ingress Tool Transfer"],
      "suggested_severity": null
    }
  ]
}"""

# ── Finding entry formatter (used per-finding in the prompt) ────────────

FINDING_TEMPLATE = """--- Finding {index} ---
Rule ID: {rule_id}
Severity: {severity}
Name: {name}
Description: {description}
File: {file}
Line: {line}
Matched text: "{match}"
Context snippet:
```
{context}
```"""


def format_finding(index: int, finding: dict) -> str:
    """Format a single finding dict for the LLM prompt."""
    return FINDING_TEMPLATE.format(
        index=index,
        rule_id=finding.get("rule_id", "?"),
        severity=finding.get("severity", "?"),
        name=finding.get("name", "?"),
        description=finding.get("description", "?"),
        file=finding.get("file", "?"),
        line=finding.get("line", "?"),
        match=finding.get("match", "") or "(no match text)",
        context=finding.get("context", "") or "(no context available)",
    )


def build_analysis_prompt(findings: list[dict]) -> list[dict]:
    """Build a LiteLLM-compatible message list for finding analysis.

    Parameters
    ----------
    findings:
        List of finding dicts with keys: rule_id, severity, name,
        description, file, line, match, context.

    Returns
    -------
        List of ``{"role": ..., "content": ...}`` dicts ready for
        ``litellm.completion()``.
    """
    findings_section = "\n\n".join(
        format_finding(i, f) for i, f in enumerate(findings)
    )

    user_content = (
        f"Analyze these {len(findings)} static findings from a Git repository "
        f"security scan and return verdicts for each one.\n\n"
        f"{findings_section}"
    )

    return [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "system", "content": OUTPUT_SCHEMA},
        {"role": "user", "content": user_content},
    ]
