"""Top-level analysis: parse -> heuristics -> (optional) LLM -> verdict."""

from __future__ import annotations

from . import llm
from .heuristics import run_heuristics
from .parser import parse_eml, parse_text


def _verdict(score: int) -> str:
    if score >= 70:
        return "phishing"
    if score >= 40:
        return "suspicious"
    return "legitimate"


def _combine(heuristic_score: int, llm_result) -> int:
    """Blend heuristic and LLM scores.

    Heuristics are precise on concrete signals; the LLM adds contextual
    judgment. We weight the LLM slightly higher when present, but let a very
    strong heuristic signal (e.g. executable attachment + spoofed sender)
    still dominate by taking the max as a floor.
    """
    if llm_result is None:
        return heuristic_score
    blended = round(0.45 * heuristic_score + 0.55 * llm_result.score)
    # Don't let the LLM talk us far below a strong heuristic alarm.
    if heuristic_score >= 75:
        blended = max(blended, heuristic_score - 10)
    return min(blended, 100)


def analyze_email(raw: str, is_eml: bool = False) -> dict:
    """Analyze raw email content and return a JSON-serializable report."""
    pe = parse_eml(raw) if is_eml else parse_text(raw)
    heuristic_score, findings = run_heuristics(pe)

    llm_result = llm.analyze(pe, findings)
    final_score = _combine(heuristic_score, llm_result)

    findings_sorted = sorted(findings, key=lambda f: -f.weight)

    return {
        "score": final_score,
        "verdict": _verdict(final_score),
        "engine": "hybrid" if llm_result else "heuristic",
        "summary": {
            "from": pe.from_addr,
            "from_name": pe.from_name,
            "from_domain": pe.from_domain,
            "reply_to": pe.reply_to,
            "subject": pe.subject,
            "num_links": len(pe.links),
            "num_attachments": len(pe.attachments),
        },
        "links": [
            {"href": l.href, "text": l.text, "domain": l.href_domain}
            for l in pe.links
        ],
        "attachments": [a.filename for a in pe.attachments],
        "heuristics": {
            "score": heuristic_score,
            "findings": [
                {
                    "category": f.category,
                    "severity": f.severity,
                    "weight": f.weight,
                    "detail": f.detail,
                }
                for f in findings_sorted
            ],
        },
        "llm": (
            {
                "score": llm_result.score,
                "verdict": llm_result.verdict,
                "rationale": llm_result.rationale,
                "top_signals": llm_result.top_signals,
            }
            if llm_result
            else None
        ),
    }
