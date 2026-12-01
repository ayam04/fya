from __future__ import annotations

from http.cookiejar import Cookie
from unittest.mock import Mock

from flask import Flask, make_response

from fya.checks.web_passive import InsecureCookies
from fya.detect import detect_target
from fya.engine import run_scan
from fya.models import (
    Profile,
    ScanContext,
    Severity,
    Target,
    TargetKind,
)


def test_cookie_flags_with_httponly_and_secure(serve_app):
    app = Flask(__name__)

    @app.route("/")
    def index():
        resp = make_response("ok")
        resp.set_cookie(
            "session",
            "abc",
            httponly=True,
            secure=True,
            samesite="Lax",
        )
        return resp

    base_url = serve_app(app)
    target = detect_target(base_url)

    result = run_scan(
        target,
        profile=Profile.PASSIVE,
        detect_external=False,
    )

    findings = [
        f for f in result.findings
        if f.check == "web.insecure_cookies"
    ]

    assert not findings


def test_cookie_flags_missing_httponly(serve_app):
    app = Flask(__name__)

    @app.route("/")
    def index():
        resp = make_response("ok")
        resp.set_cookie("session", "abc", secure=True)
        return resp

    base_url = serve_app(app)
    target = detect_target(base_url)

    result = run_scan(
        target,
        profile=Profile.PASSIVE,
        detect_external=False,
    )

    findings = [
        f for f in result.findings
        if f.check == "web.insecure_cookies"
    ]

    assert any(
        f.severity == Severity.MEDIUM
        and f.cwe == "CWE-1004"
        for f in findings
    )


def test_cookie_flags_missing_both(serve_app):
    app = Flask(__name__)

    @app.route("/")
    def index():
        resp = make_response("ok")
        resp.set_cookie("session", "abc")
        return resp

    base_url = serve_app(app)
    target = detect_target(base_url)

    result = run_scan(
        target,
        profile=Profile.PASSIVE,
        detect_external=False,
    )

    findings = [
        f for f in result.findings
        if f.check == "web.insecure_cookies"
    ]

    assert any("HttpOnly" in f.title for f in findings)

    assert any(
        "SameSite" in f.title and f.cwe is None
        for f in findings
    )

    # HTTP targets should not be reported for missing Secure.
    assert not any("Secure" in f.title for f in findings)


def test_cookie_flags_missing_secure_on_https():
    target = Target(
        raw="https://example.test",
        kind=TargetKind.WEB,
        scheme="https",
        host="example.test",
        port=443,
    )

    cookie = Cookie(
        version=0,
        name="session",
        value="abc",
        port=None,
        port_specified=False,
        domain="example.test",
        domain_specified=True,
        domain_initial_dot=False,
        path="/",
        path_specified=True,
        secure=False,
        expires=None,
        discard=True,
        comment=None,
        comment_url=None,
        rest={"HttpOnly": None, "SameSite": "Lax"},
        rfc2109=False,
    )

    response = Mock()
    response.cookies = [cookie]

    http = Mock()
    http.get.return_value = response

    ctx = ScanContext(
        target=target,
        profile=Profile.PASSIVE,
        http=http,
    )

    findings = list(InsecureCookies().run(ctx))

    assert any(
        "Secure" in finding.title
        and finding.cwe == "CWE-614"
        for finding in findings
    )


def test_samesite_none_without_secure_reports_only_one_finding():
    target = Target(
        raw="https://example.test",
        kind=TargetKind.WEB,
        scheme="https",
        host="example.test",
        port=443,
    )

    cookie = Cookie(
        version=0,
        name="session",
        value="abc",
        port=None,
        port_specified=False,
        domain="example.test",
        domain_specified=True,
        domain_initial_dot=False,
        path="/",
        path_specified=True,
        secure=False,
        expires=None,
        discard=True,
        comment=None,
        comment_url=None,
        rest={"HttpOnly": None, "SameSite": "None"},
        rfc2109=False,
    )

    response = Mock()
    response.cookies = [cookie]

    http = Mock()
    http.get.return_value = response

    ctx = ScanContext(
        target=target,
        profile=Profile.PASSIVE,
        http=http,
    )

    findings = list(InsecureCookies().run(ctx))

    secure_findings = [
        finding for finding in findings
        if finding.cwe == "CWE-614"
    ]

    assert len(secure_findings) == 1
    assert "SameSite=None without Secure" in secure_findings[0].title
