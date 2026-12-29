"""
Safe Passive HTML Content & Behavioral Red-Flag Analyzer for Deception Scan.

Security guarantees:
  - Never executes JavaScript or renders pages in a browser.
  - Never submits credentials, forms, or cookies.
  - Validates DNS resolution against private/loopback/reserved IPs on the initial
    URL AND on EVERY HTTP redirect hop (prevents SSRF & redirect-based SSRF).
  - Streams response bytes with a strict 512 KB cap and short timeout.
  - Only parses text/html responses using Python's stdlib HTMLParser.
"""

from __future__ import annotations

import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

import certifi
import httpx

from app.core.security import is_blocked_hostname_literal, resolve_public_ips
from app.schemas.scan import ContentAnalysisSchema
from app.services.typosquat import OFFICIAL_BRAND_DOMAINS
from ml.features.url_features import registered_domain_of

MAX_BODY_BYTES = 512 * 1024  # 512 KB cap
MAX_REDIRECTS = 4

URGENCY_PATTERNS: tuple[str, ...] = (
    "account will be suspended",
    "account has been suspended",
    "account will be locked",
    "account has been locked",
    "verify within",
    "within 24 hours",
    "within 2 hours",
    "urgent action required",
    "immediate action required",
    "act now",
    "claim your prize",
    "you have won",
    "limited time offer",
    "confirm your identity immediately",
    "unusual activity detected",
    "final warning",
    "your account will be closed",
    "kyc expired",
    "update your kyc immediately",
)

SENSITIVE_TEXT_PATTERNS: tuple[str, ...] = (
    "atm pin",
    "enter your otp",
    "one-time password",
    "card number",
    "cvv",
    "social security number",
    "ssn",
    "netbanking password",
    "seed phrase",
    "recovery phrase",
    "private key",
)

SUSPICIOUS_PAYMENT_PATTERNS: tuple[str, ...] = (
    "gift card",
    "itunes card",
    "google play card",
    "cryptocurrency",
    "bitcoin",
    "usdt",
    "ethereum",
    "crypto only",
    "wire transfer only",
    "western union",
    "direct bank transfer only",
    "send money to wallet",
)


class _SafePageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.in_title = False
        self.in_script_or_style = False
        self.title_parts: list[str] = []
        self.text_parts: list[str] = []
        self.total_links = 0
        self.dead_links = 0
        self.trust_dead_links = 0
        self.current_link_href: str | None = None
        self.current_link_text: list[str] = []
        self.password_inputs = 0
        self.form_actions: list[str] = []
        self.input_hints: list[str] = []
        self.has_meta_refresh = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}

        if t == "title":
            self.in_title = True
        elif t in ("script", "style", "noscript"):
            self.in_script_or_style = True
        elif t == "meta":
            if attr_map.get("http-equiv", "").lower() == "refresh":
                self.has_meta_refresh = True
        elif t == "form":
            action = attr_map.get("action", "").strip()
            if action:
                self.form_actions.append(action)
        elif t == "input":
            itype = attr_map.get("type", "").lower()
            if itype == "password":
                self.password_inputs += 1
            hint = f"{attr_map.get('name', '')} {attr_map.get('id', '')} {attr_map.get('placeholder', '')}".lower()
            if hint.strip():
                self.input_hints.append(hint)
        elif t == "a":
            self.total_links += 1
            href = attr_map.get("href", "").strip().lower()
            self.current_link_href = href
            self.current_link_text = []
            if href in ("", "#", "#!", "javascript:void(0)", "javascript:void(0);", "javascript:;"):
                self.dead_links += 1

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "title":
            self.in_title = False
        elif t in ("script", "style", "noscript"):
            self.in_script_or_style = False
        elif t == "a":
            if self.current_link_href in ("", "#", "#!", "javascript:void(0)", "javascript:void(0);", "javascript:;"):
                txt = " ".join(self.current_link_text).lower()
                if any(k in txt for k in ("about", "contact", "privacy", "terms", "help", "support")):
                    self.trust_dead_links += 1
            self.current_link_href = None
            self.current_link_text = []

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title_parts.append(data)
        if not self.in_script_or_style:
            cleaned = data.strip()
            if cleaned:
                self.text_parts.append(cleaned)
                if self.current_link_href is not None:
                    self.current_link_text.append(cleaned)


def analyze_page_content_safe(
    normalized_url: str,
    is_official_brand: bool = False,
    timeout: float = 5.0,
) -> ContentAnalysisSchema:
    current_url = normalized_url
    redirect_chain: list[str] = []
    notes: list[str] = []

    headers = {
        "User-Agent": "Mozilla/5.0 (compatible; DeceptionScan/2.0; +passive-security-check)",
        "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5",
        "Accept-Language": "en-US,en;q=0.8",
    }

    html_text: str | None = None
    final_status_code: int | None = None

    try:
        with httpx.Client(
            timeout=timeout,
            follow_redirects=False,
            verify=certifi.where(),
        ) as client:
            for _ in range(MAX_REDIRECTS + 1):
                parts = urlsplit(current_url)
                host = (parts.hostname or "").lower().rstrip(".")
                if parts.scheme.lower() not in ("http", "https") or is_blocked_hostname_literal(host):
                    return ContentAnalysisSchema(
                        status="blocked",
                        final_url=current_url,
                        redirect_chain=redirect_chain,
                        notes=["Content scan blocked: destination resolved to a local, private, or reserved address."],
                    )
                public_ips, block_reason = resolve_public_ips(host, port=parts.port or (443 if parts.scheme == "https" else 80))
                if not public_ips:
                    return ContentAnalysisSchema(
                        status="blocked" if block_reason and "blocked" in block_reason.lower() else "unavailable",
                        final_url=current_url,
                        redirect_chain=redirect_chain,
                        notes=[block_reason or "Could not resolve host for content inspection."],
                    )

                with client.stream("GET", current_url, headers=headers) as resp:
                    final_status_code = resp.status_code
                    if resp.status_code in (301, 302, 303, 307, 308):
                        loc = resp.headers.get("location")
                        if not loc:
                            break
                        next_url = urljoin(current_url, loc)
                        redirect_chain.append(next_url)
                        current_url = next_url
                        continue

                    content_type = resp.headers.get("content-type", "").lower()
                    if "text/html" not in content_type and "application/xhtml" not in content_type:
                        return ContentAnalysisSchema(
                            status="unavailable",
                            final_url=current_url,
                            http_status=final_status_code,
                            redirect_chain=redirect_chain,
                            notes=[f"Non-HTML response ({content_type or 'unknown content-type'}); static HTML inspection skipped."],
                        )

                    chunks: list[bytes] = []
                    total = 0
                    for chunk in resp.iter_bytes():
                        total += len(chunk)
                        if total > MAX_BODY_BYTES:
                            chunks.append(chunk[: max(0, MAX_BODY_BYTES - (total - len(chunk)))])
                            notes.append("Response truncated at 512 KB safety limit.")
                            break
                        chunks.append(chunk)
                    raw_bytes = b"".join(chunks)
                    html_text = raw_bytes.decode(resp.encoding or "utf-8", errors="ignore")
                    break
    except httpx.TimeoutException:
        return ContentAnalysisSchema(
            status="unavailable",
            final_url=current_url,
            redirect_chain=redirect_chain,
            notes=["Content scan timed out (not counted as safe)."],
        )
    except Exception:
        return ContentAnalysisSchema(
            status="unavailable",
            final_url=current_url,
            redirect_chain=redirect_chain,
            notes=["Could not fetch static HTML for passive inspection (site may block bots or be unreachable)."],
        )

    if html_text is None:
        return ContentAnalysisSchema(
            status="unavailable",
            final_url=current_url,
            http_status=final_status_code,
            redirect_chain=redirect_chain,
            notes=["No HTML body received (redirect limit reached or empty response)."],
        )

    parser = _SafePageParser()
    try:
        parser.feed(html_text)
    except Exception:
        notes.append("HTML parser encountered malformed markup.")

    page_title = " ".join(parser.title_parts).strip()[:160]
    body_text = re.sub(r"\s+", " ", " ".join(parser.text_parts)).lower()
    final_reg_domain = registered_domain_of(current_url) or (urlsplit(current_url).hostname or "")

    # 1. Urgency tactics
    urgency_hits = [p for p in URGENCY_PATTERNS if p in body_text]

    # 2. Sensitive data requests
    sensitive_hits = [p for p in SENSITIVE_TEXT_PATTERNS if p in body_text]
    joined_hints = " ".join(parser.input_hints)
    has_otp_field = any(k in joined_hints for k in ("otp", "one-time", "pin", "cvv", "cardnumber", "card_number", "ssn"))
    has_password_field = parser.password_inputs > 0

    # Check if forms submit to a different registered domain
    external_form_actions: list[str] = []
    for action in parser.form_actions:
        if action.startswith(("http://", "https://")):
            action_reg = registered_domain_of(action)
            if action_reg and final_reg_domain and action_reg != final_reg_domain:
                external_form_actions.append(action_reg)

    # 3. Suspicious payment methods
    payment_hits = [p for p in SUSPICIOUS_PAYMENT_PATTERNS if p in body_text]

    # 4. Broken / dead links & quality
    dead_ratio = round(parser.dead_links / parser.total_links, 3) if parser.total_links > 0 else 0.0

    # 5. Page title brand impersonation mismatch (e.g., title claims "PayPal" on non-PayPal domain)
    title_mismatch_brand: str | None = None
    title_lower = page_title.lower()
    if not is_official_brand:
        for brand, official_domains in OFFICIAL_BRAND_DOMAINS.items():
            if len(brand) >= 5 and brand in title_lower and final_reg_domain not in official_domains:
                # Avoid false positives on generic words
                if brand not in ("apple", "discord"):
                    title_mismatch_brand = brand
                    break

    findings: list[str] = []
    if title_mismatch_brand:
        findings.append(
            f"Page title mentions '{title_mismatch_brand.title()}' while the domain is '{final_reg_domain}'."
        )
    if urgency_hits:
        findings.append(f"Urgency/pressure phrasing detected: {', '.join(urgency_hits[:3])}.")
    if sensitive_hits or has_otp_field:
        detail = ", ".join(sensitive_hits[:3]) if sensitive_hits else "OTP/PIN/card input field"
        findings.append(f"Requests sensitive credentials/data ({detail}).")
    if external_form_actions:
        findings.append(
            f"HTML form submits data to an external domain: {', '.join(sorted(set(external_form_actions))[:3])}."
        )
    if payment_hits:
        findings.append(f"Mentions irreversible/high-risk payment methods: {', '.join(payment_hits[:3])}.")
    if parser.trust_dead_links >= 2 or (parser.total_links >= 8 and dead_ratio >= 0.45):
        findings.append(
            f"High proportion of dead/placeholder links ({parser.dead_links}/{parser.total_links} links point to '#' or void)."
        )
    if parser.has_meta_refresh:
        findings.append("Page uses HTML meta-refresh redirect.")
    if final_status_code and final_status_code in (403, 503):
        notes.append(f"Server returned HTTP {final_status_code} (bot protection may limit passive content checks).")

    return ContentAnalysisSchema(
        status="analyzed",
        final_url=current_url,
        http_status=final_status_code,
        page_title=page_title or None,
        redirect_chain=redirect_chain,
        has_password_field=has_password_field,
        has_otp_or_card_field=has_otp_field or bool(sensitive_hits),
        external_form_actions=sorted(set(external_form_actions))[:5],
        urgency_phrases=urgency_hits[:6],
        sensitive_data_phrases=sensitive_hits[:6],
        suspicious_payment_phrases=payment_hits[:6],
        total_links=parser.total_links,
        dead_links=parser.dead_links,
        dead_link_ratio=dead_ratio,
        trust_dead_links=parser.trust_dead_links,
        title_brand_mismatch=title_mismatch_brand,
        has_meta_refresh=parser.has_meta_refresh,
        findings=findings,
        notes=notes,
    )
