"""Explainable heuristic phishing signals.

Each check returns zero or more Findings. A Finding carries a weight (0-100
contribution to risk), a category, and a human-readable explanation so the
verdict is always auditable.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .parser import DANGEROUS_EXT, ParsedEmail

# Domains commonly impersonated by phishing campaigns.
HIGH_VALUE_BRANDS = [
    "paypal", "apple", "icloud", "microsoft", "office365", "outlook",
    "google", "gmail", "amazon", "netflix", "facebook", "instagram",
    "linkedin", "bankofamerica", "wellsfargo", "chase", "citibank",
    "americanexpress", "amex", "dhl", "fedex", "ups", "usps", "irs",
    "dropbox", "docusign", "adobe", "coinbase", "binance",
]

SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "club", "click", "link", "country", "gq",
    "cf", "ml", "ga", "tk", "work", "fit", "review", "loan", "kim", "men",
    "rest", "live", "icu", "buzz", "monster", "cam", "support",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc", "lnkd.in",
}

URGENCY_TERMS = [
    "urgent", "immediately", "action required", "act now", "right away",
    "within 24 hours", "within 48 hours", "final notice", "last warning",
    "your account will be", "suspended", "deactivated", "locked", "expire",
    "expired", "limited time", "verify now", "failure to", "avoid suspension",
]

CREDENTIAL_TERMS = [
    "verify your account", "confirm your password", "update your password",
    "login to verify", "confirm your identity", "validate your account",
    "re-enter your", "sign in to confirm", "social security", "ssn",
    "credit card number", "card number", "cvv", "banking details",
    "wire transfer", "bank transfer", "gift card", "one-time password",
    "otp", "2fa code", "verification code", "seed phrase", "private key",
]

GENERIC_GREETINGS = [
    "dear customer", "dear user", "dear account holder", "dear member",
    "dear valued customer", "dear client", "dear sir/madam", "hello user",
    "attention account holder",
]

IP_HOST_RE = re.compile(r"^https?://(\d{1,3}\.){3}\d{1,3}([:/]|$)", re.IGNORECASE)
PUNYCODE_RE = re.compile(r"xn--", re.IGNORECASE)


@dataclass
class Finding:
    category: str
    weight: int
    detail: str
    severity: str = "medium"  # info | low | medium | high


def _registrable(domain: str) -> str:
    """Naive eTLD+1 (good enough without an external PSL dependency)."""
    parts = domain.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else domain


def _tld(domain: str) -> str:
    return domain.rsplit(".", 1)[-1].lower() if "." in domain else ""


def _contains_any(haystack: str, needles) -> list[str]:
    h = haystack.lower()
    return [n for n in needles if n in h]


def check_sender(pe: ParsedEmail) -> list[Finding]:
    out: list[Finding] = []
    fd = pe.from_domain
    name = (pe.from_name or "").lower()

    # Display name claims a brand the sending domain doesn't match.
    for brand in HIGH_VALUE_BRANDS:
        if brand in name and brand not in fd:
            out.append(Finding(
                "sender", 22, severity="high",
                detail=f'Display name references "{brand}" but the sending '
                       f'domain is "{fd or "unknown"}", not an official {brand} domain.',
            ))
            break

    # Display name is itself an email address (classic spoof trick).
    if "@" in name and pe.from_addr and name.strip() != pe.from_addr.lower():
        out.append(Finding(
            "sender", 12, severity="medium",
            detail="Display name is formatted as an email address that differs "
                   "from the actual sender address.",
        ))

    # Reply-To points to a different domain than From.
    if pe.reply_to_domain and pe.reply_to_domain != fd:
        out.append(Finding(
            "sender", 18, severity="high",
            detail=f'Reply-To domain "{pe.reply_to_domain}" differs from the '
                   f'From domain "{fd or "unknown"}" — replies would go elsewhere.',
        ))

    # Return-Path mismatch.
    rp = pe.return_path.strip("<>").rsplit("@", 1)[-1].lower() if "@" in pe.return_path else ""
    if rp and fd and _registrable(rp) != _registrable(fd):
        out.append(Finding(
            "sender", 10, severity="medium",
            detail=f'Return-Path domain "{rp}" does not match the From domain "{fd}".',
        ))

    # Freemail sender claiming to be an organization.
    freemail = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "aol.com", "proton.me"}
    if fd in freemail:
        for brand in HIGH_VALUE_BRANDS:
            if brand in name or brand in (pe.subject or "").lower():
                out.append(Finding(
                    "sender", 16, severity="high",
                    detail=f'Message invokes "{brand}" but is sent from a free '
                           f'email account ({fd}).',
                ))
                break
    return out


def check_auth(pe: ParsedEmail) -> list[Finding]:
    out: list[Finding] = []
    ar = (pe.auth_results or "").lower()
    if not ar:
        return out
    for mech in ("spf", "dkim", "dmarc"):
        if re.search(rf"{mech}=(fail|softfail|none|permerror|temperror)", ar):
            out.append(Finding(
                "authentication", 20, severity="high",
                detail=f"Email authentication {mech.upper()} did not pass "
                       f"(found {mech}=fail/none in headers).",
            ))
    return out


def check_links(pe: ParsedEmail) -> list[Finding]:
    out: list[Finding] = []
    fd_reg = _registrable(pe.from_domain) if pe.from_domain else ""

    for link in pe.links:
        d = link.href_domain
        reg = _registrable(d)

        if IP_HOST_RE.match(link.href):
            out.append(Finding(
                "url", 24, severity="high",
                detail=f"Link points to a raw IP address instead of a domain: {link.href[:80]}",
            ))
        if PUNYCODE_RE.search(d):
            out.append(Finding(
                "url", 22, severity="high",
                detail=f'Link uses a punycode (xn--) domain that can mimic a real '
                       f'brand: {d}',
            ))
        if _tld(d) in SUSPICIOUS_TLDS:
            out.append(Finding(
                "url", 12, severity="medium",
                detail=f'Link uses a high-abuse top-level domain (.{_tld(d)}): {d}',
            ))
        if reg in URL_SHORTENERS:
            out.append(Finding(
                "url", 10, severity="medium",
                detail=f"Link uses a URL shortener ({reg}) that hides the true destination.",
            ))
        # Anchor text shows a brand/URL that disagrees with the real href.
        if link.text:
            t = link.text.lower().strip()
            t_url = re.search(r"[a-z0-9.-]+\.[a-z]{2,}", t)
            if t_url:
                shown = _registrable(t_url.group(0))
                if shown and reg and shown != reg:
                    out.append(Finding(
                        "url", 26, severity="high",
                        detail=f'Link text shows "{shown}" but actually goes to "{reg}".',
                    ))
            for brand in HIGH_VALUE_BRANDS:
                if brand in t and brand not in reg:
                    out.append(Finding(
                        "url", 18, severity="high",
                        detail=f'Link text mentions "{brand}" but resolves to "{reg}".',
                    ))
                    break
        # Lookalike of a known brand (brand appears in domain but registrable
        # domain isn't the official one).
        for brand in HIGH_VALUE_BRANDS:
            if brand in d and not reg.startswith(brand + "."):
                out.append(Finding(
                    "url", 14, severity="medium",
                    detail=f'Link domain "{d}" embeds the "{brand}" brand without '
                           f'being an official {brand} domain.',
                ))
                break
        # Link domain unrelated to a legitimate-looking sender.
        if fd_reg and reg and reg != fd_reg and reg not in URL_SHORTENERS:
            # only mild — many legit mails link elsewhere
            pass

    return out


def check_attachments(pe: ParsedEmail) -> list[Finding]:
    out: list[Finding] = []
    for att in pe.attachments:
        ext = att.ext
        # Double extension e.g. invoice.pdf.exe
        if re.search(r"\.(pdf|doc|docx|xls|jpg|png|txt)\.\w+$", att.filename, re.IGNORECASE):
            out.append(Finding(
                "attachment", 28, severity="high",
                detail=f'Attachment "{att.filename}" uses a deceptive double extension.',
            ))
        if ext in {"exe", "scr", "js", "vbs", "bat", "cmd", "com", "pif", "jar", "ps1", "hta", "lnk"}:
            out.append(Finding(
                "attachment", 26, severity="high",
                detail=f'Attachment "{att.filename}" is a directly executable file type (.{ext}).',
            ))
        elif ext in DANGEROUS_EXT:
            out.append(Finding(
                "attachment", 12, severity="medium",
                detail=f'Attachment "{att.filename}" (.{ext}) is a type frequently '
                       f'used to deliver malware.',
            ))
    return out


def check_content(pe: ParsedEmail) -> list[Finding]:
    out: list[Finding] = []
    body = pe.text or ""
    subject = pe.subject or ""
    combined = f"{subject}\n{body}"

    urgency = _contains_any(combined, URGENCY_TERMS)
    if urgency:
        out.append(Finding(
            "content", min(6 + 4 * len(urgency), 20), severity="medium",
            detail="Pressure/urgency language: " + ", ".join(f'"{u}"' for u in urgency[:4]),
        ))

    creds = _contains_any(combined, CREDENTIAL_TERMS)
    if creds:
        out.append(Finding(
            "content", min(10 + 6 * len(creds), 28), severity="high",
            detail="Requests sensitive credentials/payment: "
                   + ", ".join(f'"{c}"' for c in creds[:4]),
        ))

    greet = _contains_any(body, GENERIC_GREETINGS)
    if greet:
        out.append(Finding(
            "content", 8, severity="low",
            detail=f'Generic, non-personalized greeting ("{greet[0]}").',
        ))

    # All-caps shouting in subject.
    letters = re.sub(r"[^A-Za-z]", "", subject)
    if len(letters) >= 8 and letters.isupper():
        out.append(Finding(
            "content", 6, severity="low",
            detail="Subject line is written in all caps to grab attention.",
        ))
    return out


ALL_CHECKS = [
    check_sender, check_auth, check_links, check_attachments, check_content,
]


def run_heuristics(pe: ParsedEmail) -> tuple[int, list[Finding]]:
    """Return (heuristic_score 0-100, findings)."""
    findings: list[Finding] = []
    for check in ALL_CHECKS:
        findings.extend(check(pe))

    # Diminishing-returns aggregation so many small signals can't trivially
    # max out, but several strong ones still push the score high.
    score = 0.0
    for f in sorted(findings, key=lambda x: -x.weight):
        score += f.weight * (1 - score / 100)
    return round(min(score, 100)), findings
