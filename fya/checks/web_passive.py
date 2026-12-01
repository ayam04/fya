from __future__ import annotations

from ..models import Confidence, Finding, Profile, ScanContext, Severity, TargetKind
from ..registry import Check, register

_HEADERS = {
    "content-security-policy": (
        Severity.MEDIUM,
        "Missing Content-Security-Policy header",
        "No Content-Security-Policy header was returned. CSP is the primary defense-in-depth "
        "control against cross-site scripting and data injection in the browser.",
        "Set a Content-Security-Policy that restricts script and object sources to trusted origins.",
        "A05:2021 Security Misconfiguration",
        "CWE-693",
    ),
    "strict-transport-security": (
        Severity.MEDIUM,
        "Missing Strict-Transport-Security (HSTS) header",
        "No HSTS header was returned. Without HSTS, clients can be downgraded to plaintext HTTP "
        "and are exposed to man-in-the-middle attacks.",
        "Send Strict-Transport-Security: max-age=31536000; includeSubDomains on HTTPS responses.",
        "A05:2021 Security Misconfiguration",
        "CWE-319",
    ),
    "x-content-type-options": (
        Severity.LOW,
        "Missing X-Content-Type-Options header",
        "Responses do not send X-Content-Type-Options: nosniff, allowing browsers to MIME-sniff "
        "content and interpret responses as an unintended type.",
        "Add X-Content-Type-Options: nosniff to all responses.",
        "A05:2021 Security Misconfiguration",
        "CWE-693",
    ),
    "x-frame-options": (
        Severity.LOW,
        "Missing clickjacking protection",
        "Neither X-Frame-Options nor a CSP frame-ancestors directive was found, so the page can be "
        "framed by other origins and is exposed to clickjacking.",
        "Set X-Frame-Options: DENY or a CSP frame-ancestors 'none' directive.",
        "A05:2021 Security Misconfiguration",
        "CWE-1021",
    ),
    "referrer-policy": (
        Severity.INFO,
        "Missing Referrer-Policy header",
        "No Referrer-Policy header was returned; full URLs may leak to third parties via the Referer header.",
        "Set Referrer-Policy: no-referrer-when-downgrade or stricter.",
        "A05:2021 Security Misconfiguration",
        "CWE-200",
    ),
}


@register
class SecurityHeaders(Check):
    name = "web.security_headers"
    title = "HTTP security headers"
    target_kinds = (TargetKind.WEB,)
    min_profile = Profile.PASSIVE

    def run(self, ctx: ScanContext):
        base = ctx.target.base_url()
        if not base:
            return

        response = ctx.http.get(base)
        if response is None:
            return

        present = {k.lower(): v for k, v in response.headers.items()}
        csp = present.get("content-security-policy", "")

        for header, (sev, title, desc, fix, category, cwe) in _HEADERS.items():
            if header == "x-frame-options" and "frame-ancestors" in csp:
                continue

            if header == "strict-transport-security" and ctx.target.scheme != "https":
                continue

            if header not in present:
                yield Finding(
                    check=self.name,
                    title=title,
                    severity=sev,
                    confidence=Confidence.HIGH,
                    category=category,
                    cwe=cwe,
                    description=desc,
                    remediation=fix,
                    location=base,
                    evidence=f"response headers: {sorted(present.keys())}",
                    references=["https://owasp.org/www-project-secure-headers/"],
                )


@register
class ServerDisclosure(Check):
    name = "web.version_disclosure"
    title = "Server version disclosure"
    target_kinds = (TargetKind.WEB,)
    min_profile = Profile.PASSIVE

    def run(self, ctx: ScanContext):
        base = ctx.target.base_url()
        if not base:
            return

        response = ctx.http.get(base)
        if response is None:
            return

        for header in ("server", "x-powered-by", "x-aspnet-version"):
            value = response.headers.get(header)

            if value and any(ch.isdigit() for ch in value):
                yield Finding(
                    check=self.name,
                    title=f"Version disclosed in {header} header",
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    category="A05:2021 Security Misconfiguration",
                    cwe="CWE-200",
                    description=f"The {header} header reveals software and version ({value}), which "
                    "helps an attacker match the target to known CVEs.",
                    remediation=f"Suppress or genericize the {header} header at the server or proxy.",
                    location=base,
                    evidence=f"{header}: {value}",
                    references=["https://owasp.org/www-community/Security_Misconfiguration"],
                )


@register
class InsecureCookies(Check):
    name = "web.insecure_cookies"
    title = "Insecure cookie flags"
    target_kinds = (TargetKind.WEB,)
    min_profile = Profile.PASSIVE

    def run(self, ctx: ScanContext):
        base = ctx.target.base_url()
        if not base:
            return

        response = ctx.http.get(base)
        if response is None:
            return

        is_https = ctx.target.scheme == "https"

        for cookie in response.cookies:
            rest = getattr(cookie, "_rest", {}) or {}
            attributes = {key.lower(): value for key, value in rest.items()}

            same_site = attributes.get("samesite")
            same_site_none = (
                same_site is not None
                and str(same_site).lower() == "none"
            )

            # Check HttpOnly independently.
            if "httponly" not in attributes:
                yield self._cookie_finding(
                    base=base,
                    cookie_name=cookie.name,
                    flag="HttpOnly",
                    cwe="CWE-1004",
                    severity=Severity.MEDIUM,
                    description=(
                        f"The cookie '{cookie.name}' is not marked HttpOnly. "
                        "Client-side JavaScript may be able to access it."
                    ),
                    remediation=(
                        "Set the HttpOnly attribute unless client-side "
                        "JavaScript intentionally needs access to the cookie."
                    ),
                )

            # Avoid duplicate Secure findings for SameSite=None cookies.
            if not cookie.secure and same_site_none:
                yield self._cookie_finding(
                    base=base,
                    cookie_name=cookie.name,
                    flag="SameSite=None without Secure",
                    cwe="CWE-614",
                    severity=Severity.LOW,
                    description=(
                        f"The cookie '{cookie.name}' uses SameSite=None "
                        "without the Secure attribute."
                    ),
                    remediation=(
                        "Add the Secure attribute when using SameSite=None."
                    ),
                )

            elif is_https and not cookie.secure:
                yield self._cookie_finding(
                    base=base,
                    cookie_name=cookie.name,
                    flag="Secure",
                    cwe="CWE-614",
                    severity=Severity.LOW,
                    description=(
                        f"The cookie '{cookie.name}' is served over HTTPS "
                        "but is not marked Secure."
                    ),
                    remediation=(
                        "Add the Secure attribute to cookies served over HTTPS."
                    ),
                )

            # Check whether a SameSite policy is specified.
            if same_site is None:
                yield self._cookie_finding(
                    base=base,
                    cookie_name=cookie.name,
                    flag="SameSite",
                    cwe=None,
                    severity=Severity.LOW,
                    description=(
                        f"The cookie '{cookie.name}' does not specify a "
                        "SameSite policy."
                    ),
                    remediation=(
                        "Set an appropriate SameSite policy, such as Lax or Strict."
                    ),
                )

    def _cookie_finding(
        self,
        base,
        cookie_name,
        flag,
        cwe,
        severity,
        description,
        remediation,
    ) -> Finding:
        return Finding(
            check=self.name,
            title=f"Cookie '{cookie_name}' missing or misconfigured {flag}",
            severity=severity,
            confidence=Confidence.HIGH,
            category="A05:2021 Security Misconfiguration",
            cwe=cwe,
            description=description,
            remediation=remediation,
            location=base,
            evidence=f"Set-Cookie: {cookie_name}=...",
            references=[
                "https://owasp.org/www-community/controls/SecureCookieAttribute"
            ],
        )
