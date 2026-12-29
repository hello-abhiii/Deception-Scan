"""
Typosquatting, homoglyph, TLD mismatch, and brand impersonation detector.

Checks the registered domain (eTLD+1) and subdomains against a curated list of
commonly impersonated global & Indian brands without relying on naive substring
matching (so 'https://www.amazon.in' is recognized as an OFFICIAL domain, while
'https://amaz0n.com', 'https://rnicrosoft.com', or 'https://paypal.security-update.xyz'
are flagged with clear explanations).
"""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from ml.features.url_features import RISKY_TLDS, registered_domain_of

# Brand key -> tuple of official registered domains (lowercased)
OFFICIAL_BRAND_DOMAINS: dict[str, tuple[str, ...]] = {
    "amazon": (
        "amazon.com", "amazon.in", "amazon.co.uk", "amazon.de", "amazon.fr",
        "amazon.ca", "amazon.co.jp", "amazon.com.au", "amazon.ae", "amazon.sg", "amzn.to",
    ),
    "google": ("google.com", "google.co.in", "google.co.uk", "googleapis.com", "gstatic.com", "accounts.google.com"),
    "paypal": ("paypal.com", "paypal.me"),
    "microsoft": ("microsoft.com", "live.com", "outlook.com", "office.com", "office365.com", "microsoftonline.com"),
    "apple": ("apple.com", "icloud.com"),
    "netflix": ("netflix.com",),
    "facebook": ("facebook.com", "fb.com", "messenger.com"),
    "instagram": ("instagram.com",),
    "whatsapp": ("whatsapp.com", "wa.me"),
    "github": ("github.com", "github.io"),
    "linkedin": ("linkedin.com",),
    "twitter": ("twitter.com", "x.com"),
    "youtube": ("youtube.com", "youtu.be"),
    "flipkart": ("flipkart.com",),
    "paytm": ("paytm.com",),
    "phonepe": ("phonepe.com",),
    "hdfcbank": ("hdfcbank.com",),
    "icicibank": ("icicibank.com",),
    "sbi": ("onlinesbi.sbi", "sbi.co.in"),
    "axisbank": ("axisbank.com",),
    "kotak": ("kotak.com",),
    "chase": ("chase.com",),
    "bankofamerica": ("bankofamerica.com",),
    "wellsfargo": ("wellsfargo.com",),
    "citibank": ("citi.com", "citibank.com"),
    "coinbase": ("coinbase.com",),
    "binance": ("binance.com",),
    "stripe": ("stripe.com",),
    "dropbox": ("dropbox.com",),
    "docusign": ("docusign.com", "docusign.net"),
    "adobe": ("adobe.com",),
    "zoom": ("zoom.us",),
    "telegram": ("telegram.org", "t.me"),
    "discord": ("discord.com", "discord.gg"),
    "wikipedia": ("wikipedia.org",),
    "reddit": ("reddit.com",),
}

# Common visual substitutions used in typosquatting / homograph attacks
_CONFUSABLE_MULTI = (
    ("rn", "m"),
    ("vv", "w"),
    ("cl", "d"),
    ("nn", "m"),
)
_CONFUSABLE_SINGLE = str.maketrans(
    {
        "0": "o",
        "1": "l",
        "3": "e",
        "4": "a",
        "5": "s",
        "6": "g",
        "7": "t",
        "8": "b",
        "9": "g",
        "@": "a",
        "$": "s",
        "!": "i",
        # Cyrillic / Greek lookalikes
        "\u0430": "a",
        "\u0435": "e",
        "\u043e": "o",
        "\u0440": "p",
        "\u0441": "c",
        "\u0445": "x",
        "\u0443": "y",
        "\u0456": "i",
        "\u03b1": "a",
        "\u03bf": "o",
    }
)


def _skeleton(label: str) -> str:
    """Fold leetspeak, multi-char swaps ('rn' -> 'm'), and Unicode lookalikes."""
    s = unicodedata.normalize("NFKC", label).lower()
    s = s.translate(_CONFUSABLE_SINGLE)
    for src, dst in _CONFUSABLE_MULTI:
        s = s.replace(src, dst)
    return s


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


@dataclass
class BrandCheckResult:
    is_official_brand_domain: bool = False
    matched_official_brand: str | None = None
    impersonated_brand: str | None = None
    attack_type: str | None = None  # typosquat | homoglyph | subdomain_impersonation | tld_mismatch | combo_squat
    risk_adjustment: int = 0
    findings: list[str] = field(default_factory=list)


def analyze_brand_and_typosquat(normalized_url: str) -> BrandCheckResult:
    parts = urlsplit(normalized_url)
    hostname = (parts.hostname or "").lower().rstrip(".")
    reg_domain = registered_domain_of(normalized_url) or hostname
    path_and_query = f"{parts.path or ''}?{parts.query or ''}".lower()

    if not reg_domain or "." not in reg_domain:
        return BrandCheckResult()

    # Split registered domain into primary label and suffix
    reg_label, suffix = reg_domain.split(".", 1)
    tld_final = suffix.split(".")[-1]
    subdomain = hostname[: -len(reg_domain)].rstrip(".") if hostname.endswith(reg_domain) else ""
    label_skel = _skeleton(reg_label)

    # 1. Exact official domain match
    for brand, official_domains in OFFICIAL_BRAND_DOMAINS.items():
        if reg_domain in official_domains:
            return BrandCheckResult(
                is_official_brand_domain=True,
                matched_official_brand=brand,
                risk_adjustment=0,
                findings=[f"Registered domain '{reg_domain}' matches a known official domain for {brand.title()}."],
            )

    res = BrandCheckResult()

    # 2. Check registered domain for typosquatting / homoglyph / combo-squatting / TLD mismatch
    for brand, official_domains in OFFICIAL_BRAND_DOMAINS.items():
        if len(brand) < 4:
            continue

        # Homoglyph / leetspeak exact match (e.g., amaz0n.com, paypa1.com, rnicrosoft.com)
        if label_skel == brand and reg_label != brand:
            res.impersonated_brand = brand
            res.attack_type = "homoglyph"
            res.risk_adjustment = max(res.risk_adjustment, 58)
            res.findings.append(
                f"Possible homoglyph/character-swap typosquat: '{reg_label}' closely mimics '{brand}' (official: {official_domains[0]})."
            )
            return res

        # Same exact brand label on an unofficial/risky TLD (e.g., amazon.xyz, paypal.top)
        if reg_label == brand and reg_domain not in official_domains:
            res.impersonated_brand = brand
            res.attack_type = "tld_mismatch"
            if tld_final in RISKY_TLDS:
                res.risk_adjustment = max(res.risk_adjustment, 52)
                res.findings.append(
                    f"Brand name '{brand}' is using an unusual/high-risk extension '.{suffix}' instead of official '{official_domains[0]}'."
                )
            else:
                res.risk_adjustment = max(res.risk_adjustment, 30)
                res.findings.append(
                    f"Domain '{reg_domain}' uses brand name '{brand}' on an unlisted extension (official examples: {', '.join(official_domains[:2])})."
                )
            return res

        # Combo-squatting (e.g., amazon-security-update.com, paypal-verify-login.xyz)
        if brand in reg_label and reg_label != brand:
            res.impersonated_brand = brand
            res.attack_type = "combo_squat"
            res.risk_adjustment = max(res.risk_adjustment, 45)
            res.findings.append(
                f"Domain '{reg_domain}' embeds the brand '{brand}' inside an unofficial domain name (official: {official_domains[0]})."
            )
            return res

        # Edit distance 1 (or 2 for longer brand names >= 7 chars) on raw or skeletonized label
        dist_raw = _levenshtein(reg_label, brand)
        dist_skel = _levenshtein(label_skel, brand)
        best_dist = min(dist_raw, dist_skel)
        max_allowed = 1 if len(brand) <= 6 else 2
        if 0 < best_dist <= max_allowed and abs(len(reg_label) - len(brand)) <= 2:
            res.impersonated_brand = brand
            res.attack_type = "typosquat"
            res.risk_adjustment = max(res.risk_adjustment, 50 if best_dist == 1 else 36)
            res.findings.append(
                f"Possible typosquatting: '{reg_domain}' is only {best_dist} edit(s) away from '{brand}' (official: {official_domains[0]})."
            )
            return res

    # 3. Brand impersonation inside subdomain (e.g., paypal.security-update.com)
    if subdomain:
        sub_skel = _skeleton(subdomain)
        for brand, official_domains in OFFICIAL_BRAND_DOMAINS.items():
            if len(brand) >= 4 and (brand in subdomain or brand in sub_skel):
                res.impersonated_brand = brand
                res.attack_type = "subdomain_impersonation"
                res.risk_adjustment = max(res.risk_adjustment, 48)
                res.findings.append(
                    f"Brand '{brand}' appears in the subdomain while the actual registered domain is '{reg_domain}' (official: {official_domains[0]})."
                )
                return res

    # 4. Mention of well-known brand in path/query on risky TLD
    if tld_final in RISKY_TLDS:
        for brand in ("paypal", "amazon", "microsoft", "apple", "netflix", "google", "hdfc", "icici", "sbi", "paytm"):
            if brand in path_and_query:
                res.impersonated_brand = brand
                res.attack_type = "tld_mismatch"
                res.risk_adjustment = max(res.risk_adjustment, 32)
                res.findings.append(
                    f"Unusual extension '.{suffix}' combined with '{brand}' in the URL path/query."
                )
                return res

    return res
