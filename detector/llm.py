"""Optional LLM reasoning layer (Anthropic).

If ANTHROPIC_API_KEY is set and the SDK is installed, the model reads the
email plus the heuristic findings and returns its own risk score and a short
written rationale. If anything is missing, this layer is skipped cleanly and
the system runs on heuristics alone.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass

from .heuristics import Finding
from .parser import ParsedEmail

MODEL = os.environ.get("CYBERTACTIC_MODEL", "claude-sonnet-4-6")

SYSTEM = (
    "You are CyberTactic AI, a phishing-detection analyst. You receive a "
    "parsed email and a list of automated heuristic findings. Judge how likely "
    "the email is a phishing or social-engineering attempt. Weigh sender "
    "spoofing, mismatched/obfuscated links, credential or payment requests, "
    "urgency, and authentication failures. Be calibrated: legitimate "
    "transactional mail should score low even if it contains links. "
    "Respond ONLY with a compact JSON object: "
    '{"score": <int 0-100>, "verdict": "<legitimate|suspicious|phishing>", '
    '"rationale": "<2-4 sentence explanation>", '
    '"top_signals": ["<short signal>", ...]}'
)


@dataclass
class LLMResult:
    score: int
    verdict: str
    rationale: str
    top_signals: list[str]


def available() -> bool:
    if not os.environ.get("ANTHROPIC_API_KEY"):
        return False
    try:
        import anthropic  # noqa: F401
        return True
    except Exception:
        return False


def _build_prompt(pe: ParsedEmail, findings: list[Finding]) -> str:
    links = [
        {"href": l.href[:200], "text": l.text[:80], "domain": l.href_domain}
        for l in pe.links[:25]
    ]
    payload = {
        "from": pe.from_addr,
        "from_name": pe.from_name,
        "reply_to": pe.reply_to,
        "subject": pe.subject,
        "from_domain": pe.from_domain,
        "auth_results": pe.auth_results[:300],
        "attachments": [a.filename for a in pe.attachments],
        "links": links,
        "body_excerpt": (pe.text or "")[:4000],
        "heuristic_findings": [
            {"category": f.category, "weight": f.weight, "detail": f.detail}
            for f in findings
        ],
    }
    return (
        "Analyze this email for phishing. Here is the structured data:\n\n"
        + json.dumps(payload, indent=2)
    )


def analyze(pe: ParsedEmail, findings: list[Finding]) -> LLMResult | None:
    """Return an LLMResult, or None if the layer is unavailable/errors."""
    if not available():
        return None
    try:
        import anthropic

        client = anthropic.Anthropic()
        msg = client.messages.create(
            model=MODEL,
            max_tokens=600,
            system=SYSTEM,
            messages=[{"role": "user", "content": _build_prompt(pe, findings)}],
        )
        text = "".join(
            block.text for block in msg.content if getattr(block, "type", "") == "text"
        ).strip()
        # Tolerate code fences.
        if text.startswith("```"):
            text = text.strip("`")
            text = text.split("\n", 1)[1] if "\n" in text else text
        start, end = text.find("{"), text.rfind("}")
        data = json.loads(text[start : end + 1])
        return LLMResult(
            score=int(max(0, min(100, data.get("score", 0)))),
            verdict=str(data.get("verdict", "")).lower() or "suspicious",
            rationale=str(data.get("rationale", "")).strip(),
            top_signals=[str(s) for s in data.get("top_signals", [])][:6],
        )
    except Exception:
        # Never let the optional layer break the pipeline.
        return None
