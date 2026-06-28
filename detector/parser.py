"""Email parsing — turn raw .eml or pasted text into a structured object."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from email import message_from_string, policy
from email.utils import getaddresses, parseaddr
from html import unescape

URL_RE = re.compile(r"""https?://[^\s<>"')]+""", re.IGNORECASE)
# Anchors of the form <a href="real">visible</a>
ANCHOR_RE = re.compile(
    r"""<a\s[^>]*href=["']?(?P<href>[^"'>\s]+)["']?[^>]*>(?P<text>.*?)</a>""",
    re.IGNORECASE | re.DOTALL,
)
TAG_RE = re.compile(r"<[^>]+>")

DANGEROUS_EXT = {
    "exe", "scr", "js", "jse", "vbs", "vbe", "bat", "cmd", "com", "pif",
    "msi", "jar", "ps1", "hta", "wsf", "lnk", "iso", "img", "docm", "xlsm",
    "pptm", "html", "htm", "zip", "rar", "7z", "ace", "gz",
}


@dataclass
class Link:
    href: str
    text: str = ""

    @property
    def href_domain(self) -> str:
        return _domain(self.href)


@dataclass
class Attachment:
    filename: str

    @property
    def ext(self) -> str:
        return self.filename.rsplit(".", 1)[-1].lower() if "." in self.filename else ""


@dataclass
class ParsedEmail:
    from_addr: str = ""
    from_name: str = ""
    reply_to: str = ""
    return_path: str = ""
    to: str = ""
    subject: str = ""
    body_text: str = ""
    body_html: str = ""
    received: list[str] = field(default_factory=list)
    auth_results: str = ""
    links: list[Link] = field(default_factory=list)
    attachments: list[Attachment] = field(default_factory=list)
    raw_headers: dict[str, str] = field(default_factory=dict)

    @property
    def from_domain(self) -> str:
        return _domain_from_addr(self.from_addr)

    @property
    def reply_to_domain(self) -> str:
        return _domain_from_addr(self.reply_to)

    @property
    def text(self) -> str:
        """Best-effort human-readable body."""
        if self.body_text.strip():
            return self.body_text
        return strip_html(self.body_html)


def _domain(url: str) -> str:
    m = re.match(r"https?://([^/:?#]+)", url, re.IGNORECASE)
    host = m.group(1).lower() if m else url.lower()
    return host[4:] if host.startswith("www.") else host


def _domain_from_addr(addr: str) -> str:
    _, email = parseaddr(addr or "")
    return email.rsplit("@", 1)[-1].lower() if "@" in email else ""


def strip_html(html: str) -> str:
    if not html:
        return ""
    text = re.sub(r"(?is)<(script|style).*?</\1>", " ", html)
    text = TAG_RE.sub(" ", text)
    return re.sub(r"\s+", " ", unescape(text)).strip()


def _extract_links(text: str, html: str) -> list[Link]:
    links: list[Link] = []
    seen: set[tuple[str, str]] = set()
    for m in ANCHOR_RE.finditer(html or ""):
        href = m.group("href").strip()
        visible = strip_html(m.group("text"))
        if href.lower().startswith(("http://", "https://")):
            key = (href, visible)
            if key not in seen:
                seen.add(key)
                links.append(Link(href=href, text=visible))
    for blob in (text, strip_html(html or "")):
        for m in URL_RE.finditer(blob or ""):
            href = m.group(0).rstrip(".,);]")
            if not any(l.href == href for l in links):
                key = (href, "")
                if key not in seen:
                    seen.add(key)
                    links.append(Link(href=href, text=""))
    return links


def parse_eml(raw: str) -> ParsedEmail:
    """Parse a full RFC822 message (headers + body)."""
    msg = message_from_string(raw, policy=policy.default)
    pe = ParsedEmail()

    pe.from_name, pe.from_addr = parseaddr(msg.get("From", ""))
    pe.reply_to = ", ".join(a for _, a in getaddresses(msg.get_all("Reply-To", [])))
    pe.return_path = msg.get("Return-Path", "")
    pe.to = ", ".join(a for _, a in getaddresses(msg.get_all("To", [])))
    pe.subject = str(msg.get("Subject", ""))
    pe.received = msg.get_all("Received", []) or []
    pe.auth_results = " ".join(
        (msg.get_all("Authentication-Results", []) or [])
        + (msg.get_all("Received-SPF", []) or [])
    )
    pe.raw_headers = {k: str(v) for k, v in msg.items()}

    if msg.is_multipart():
        for part in msg.walk():
            disp = (part.get_content_disposition() or "").lower()
            ctype = part.get_content_type()
            fname = part.get_filename()
            if fname and (disp == "attachment" or part.get_content_maintype() != "text"):
                pe.attachments.append(Attachment(filename=fname))
                continue
            try:
                payload = part.get_content()
            except Exception:
                continue
            if ctype == "text/plain":
                pe.body_text += payload if isinstance(payload, str) else ""
            elif ctype == "text/html":
                pe.body_html += payload if isinstance(payload, str) else ""
    else:
        try:
            payload = msg.get_content()
        except Exception:
            payload = msg.get_payload(decode=False) or ""
        if msg.get_content_type() == "text/html":
            pe.body_html = payload if isinstance(payload, str) else ""
        else:
            pe.body_text = payload if isinstance(payload, str) else ""

    pe.links = _extract_links(pe.body_text, pe.body_html)
    return pe


def parse_text(raw: str) -> ParsedEmail:
    """Parse loose pasted content.

    Detects 'Header: value' lines at the top; falls back to treating the
    whole thing as a body. Also handles raw .eml passed as text.
    """
    raw = raw.strip()
    looks_like_eml = bool(re.match(r"(?im)^(from|subject|to|received|date):", raw))
    if looks_like_eml:
        return parse_eml(raw)

    pe = ParsedEmail()
    has_html = "<" in raw and ">" in raw and re.search(r"</?\w+", raw)
    if has_html:
        pe.body_html = raw
    else:
        pe.body_text = raw
    pe.links = _extract_links(pe.body_text, pe.body_html)
    return pe
