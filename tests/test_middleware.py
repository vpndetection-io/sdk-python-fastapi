"""The adapter, through a real ASGI app, plus the shared corpus.

A test client connects from ``testclient``/``127.0.0.1``, which is a bogon and is
answered locally without a request. Anything that needs a served answer therefore has
to arrive wearing a public address, through a selector.
"""

from __future__ import annotations

import json
import os
import pathlib
from typing import Any

import httpx
import pytest
import vpndetection
from fastapi import Depends, FastAPI
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.testclient import TestClient
from vpndetection import AsyncVPNDetection

from vpndetection_fastapi import (
    VPNDetectionMiddleware,
    block_if,
    header_ip_selector,
    lookup,
    xff_ip_selector,
)

PUBLIC_IP = "45.83.91.1"
CORPUS = json.loads(
    (pathlib.Path(__file__).parent.parent / "testdata/testdata.json").read_text()
)
MIDDLEWARE = CORPUS["middleware"]


def serving(
    body: dict[str, Any], *, status: int = 200, headers: dict[str, str] | None = None
) -> AsyncVPNDetection:
    """A client whose every answer is ``body``, recording what it was asked about."""

    async def handle(request: httpx.Request) -> httpx.Response:
        ip = request.url.path.lstrip("/")
        asked.append(ip)
        return httpx.Response(status, json={"ip": ip, **body}, headers=headers)

    asked: list[str] = []
    client = AsyncVPNDetection(cache=False, retries=0, transport=httpx.MockTransport(handle))
    client.asked = asked  # type: ignore[attr-defined]
    return client


async def index(request: Request) -> JSONResponse:
    found = lookup(request)
    return JSONResponse(
        {
            "ip": found.ip if found else None,
            "is_vpn": found.result.is_vpn if found and found.result else None,
            "is_bogon": found.result.is_bogon if found and found.result else None,
            "error": type(found.error).__name__ if found and found.error else None,
            "error_kind": found.error.kind if found and found.error else None,  # type: ignore[attr-defined]
            "has_result": bool(found and found.result is not None),
            "attached": found is not None,
            "crawler": found.crawler if found else None,
            "verdict": found.result.user_agent.verdict
            if found and found.result and found.result.user_agent
            else None,
        }
    )


def app_with(**options: Any) -> Starlette:
    app = Starlette(routes=[Route("/", index)])
    app.add_middleware(VPNDetectionMiddleware, **options)
    return app


def get(app: Starlette, headers: dict[str, str] | None = None) -> tuple[int, dict[str, Any]]:
    # A real peer address, because TestClient's default is the literal string
    # "testclient" - which is not an address at all, so it is not a bogon and would be
    # sent to the API as if it were one.
    with TestClient(app, client=("127.0.0.1", 12345)) as client:
        response = client.get("/", headers=headers or {})
    return response.status_code, response.json()


def fixed_ip(_request: Any) -> str:
    return PUBLIC_IP


def assert_attached(case: dict[str, Any], body: dict[str, Any], client: Any, ip: str) -> None:
    """The middleware looked ``ip`` up and attached the answer: a case expecting no block
    passes with the middleware removed unless this holds. ``body`` is the index view's."""
    assert body["attached"] is True and body["ip"] == ip, case["why"]
    assert body["error"] is None, case["why"]
    if "bogon" in case:
        assert body["is_bogon"] is True and client.asked == [], case["why"]
    else:
        assert body["has_result"] is True and client.asked == [ip], case["why"]


def test_enriches_the_request_and_leaves_the_decision_to_the_app() -> None:
    client = serving({"is_vpn": True, "vpn": {"provider": "nordvpn"}})
    status, body = get(app_with(client=client, ip_selector=fixed_ip))
    assert status == 200
    assert body["attached"] is True and body["is_vpn"] is True and body["ip"] == PUBLIC_IP
    assert client.asked == [PUBLIC_IP]


def test_blocks_when_the_condition_matches_and_the_endpoint_never_runs() -> None:
    vpn = serving({"is_vpn": True, "vpn": {"provider": "nordvpn"}})
    status, body = get(
        app_with(client=vpn, ip_selector=fixed_ip, block_condition={"is_vpn": True})
    )
    assert status == 403
    assert body == {"error": "access denied"}

    clean = serving({"is_vpn": False, "vpn": {}})
    status, _ = get(
        app_with(client=clean, ip_selector=fixed_ip, block_condition={"is_vpn": True})
    )
    assert status == 200


@pytest.mark.parametrize("condition", [{"is_bot": True}, {"bot": {"verified": True}}])
def test_a_condition_on_a_bot_blocks_a_bot_and_passes_the_rest(
    condition: dict[str, Any],
) -> None:
    for is_bot, bot in ((True, {"provider": "google", "verified": True}), (False, {})):
        served = serving({"is_vpn": False, "is_bot": is_bot, "bot": bot})
        status, _ = get(
            app_with(client=served, ip_selector=fixed_ip, block_condition=condition)
        )
        assert status == (403 if is_bot else 200), f"{condition} against is_bot {is_bot}"
        assert served.asked == [PUBLIC_IP]


ASN = {
    "asn": 9009,
    "name": "M247 Europe SRL",
    "domain": "m247global.com",
    "prefix": "146.70.116.0/24",
    "country": "US",
    "rpki_status": "valid",
}


def test_an_answer_without_the_asn_type_is_read_and_a_condition_on_it_never_matches() -> None:
    warnings: list[str] = []
    keyless = serving({"is_vpn": True, "asn": ASN})
    status, body = get(
        app_with(
            client=keyless,
            ip_selector=fixed_ip,
            block_condition={"asn": {"type": "hosting"}},
            on_warn=warnings.append,
        )
    )
    assert status == 200
    assert body["error"] is None and body["is_vpn"] is True, "the answer was read and attached"
    reported = [w for w in warnings if "does not include" in w]
    assert len(reported) == 1 and "asn.type" in reported[0]

    paid = serving({"is_vpn": True, "asn": {**ASN, "type": "hosting"}})
    status, _ = get(
        app_with(
            client=paid, ip_selector=fixed_ip, block_condition={"asn": {"type": "hosting"}}
        )
    )
    assert status == 403, "the same condition blocks an answer that carries the type"


def test_an_answer_without_is_vpn_is_read_and_a_condition_on_it_never_matches() -> None:
    """The basics have no ``is_vpn``: read, attached as ``None``, and a condition on it is a
    plan gap, never a block. (An answer with ``cap_reached`` true raises instead.)"""
    warnings: list[str] = []
    basics = serving({"is_relay": False, "is_tor": False, "asn": ASN})
    status, body = get(
        app_with(
            client=basics,
            ip_selector=fixed_ip,
            block_condition={"is_vpn": True},
            on_warn=warnings.append,
        )
    )
    assert status == 200
    assert body["error"] is None and body["has_result"] is True, (
        "the answer was read and attached"
    )
    assert body["is_vpn"] is None, "absent, never false"
    reported = [w for w in warnings if "does not include" in w]
    assert len(reported) == 1 and "is_vpn" in reported[0]

    full = serving({"is_vpn": True, "asn": {**ASN, "type": "hosting"}})
    status, _ = get(
        app_with(client=full, ip_selector=fixed_ip, block_condition={"is_vpn": True})
    )
    assert status == 403, "the same condition blocks an answer that carries it"


def test_a_condition_reaches_the_evidence_fields() -> None:
    nord = serving({"is_vpn": True, "vpn": {"provider": "nordvpn"}})
    status, _ = get(
        app_with(
            client=nord, ip_selector=fixed_ip, block_condition={"vpn": {"provider": "mullvad"}}
        )
    )
    assert status == 200, "a different provider must not match"

    mullvad = serving({"is_vpn": True, "vpn": {"provider": "MULLVAD"}})
    status, _ = get(
        app_with(
            client=mullvad,
            ip_selector=fixed_ip,
            block_condition={"vpn": {"provider": "mullvad"}},
        )
    )
    assert status == 403, "a provider must compare without case"


def test_on_blocked_replaces_the_refusal() -> None:
    client = serving({"is_vpn": True, "vpn": {"provider": "nordvpn"}})
    status, body = get(
        app_with(
            client=client,
            ip_selector=fixed_ip,
            block_condition={"is_vpn": True},
            on_blocked=lambda request, found: JSONResponse(
                {"why": found.result.vpn.provider}, status_code=451
            ),
        )
    )
    assert status == 451
    assert body == {"why": "nordvpn"}


def test_skip_leaves_the_request_untouched() -> None:
    client = serving({"is_vpn": True})
    status, body = get(
        app_with(
            client=client,
            ip_selector=fixed_ip,
            block_condition={"is_vpn": True},
            skip=lambda request: request.url.path == "/",
        )
    )
    assert status == 200 and body["attached"] is False
    assert client.asked == []


def test_a_failing_lookup_lets_the_visitor_through() -> None:
    failing = serving({"error": "boom"}, status=500)
    status, body = get(
        app_with(client=failing, ip_selector=fixed_ip, block_condition={"is_vpn": True})
    )
    assert status == 200
    assert body["error"] == "VPNDetectionError"


# A key past its quota is refused with a 429 quota_exceeded and no answer (corpus
# `middleware.quotaSpent`). The middleware treats it as the capped lookup above: nothing attached,
# the request passes unless fail_closed refuses it, and the same error line is logged at most once
# a minute.
QUOTA_SPENT = MIDDLEWARE["quotaSpent"]


def spent() -> AsyncVPNDetection:
    return serving(
        QUOTA_SPENT["body"], status=QUOTA_SPENT["status"], headers=QUOTA_SPENT["headers"]
    )


def test_a_spent_quota_fails_open_with_nothing_attached_and_no_condition_evaluated() -> None:
    warnings: list[str] = []
    status, body = get(
        app_with(
            client=spent(),
            ip_selector=fixed_ip,
            block_condition=QUOTA_SPENT["condition"],
            on_warn=warnings.append,
        )
    )
    assert status == 200, "it fails open"
    assert body["attached"] is True and body["has_result"] is False, "nothing attached"
    assert body["error_kind"] == "quota_exceeded"
    assert warnings == [], (
        "the condition on is_vpn was not evaluated, so no plan gap is reported"
    )


def test_a_spent_quota_is_refused_under_fail_closed() -> None:
    status, body = get(
        app_with(
            client=spent(),
            ip_selector=fixed_ip,
            block_condition=QUOTA_SPENT["condition"],
            fail_closed=True,
        )
    )
    assert status == 403
    assert body == {"error": "access denied"}


def test_a_spent_quota_logs_at_error_level_naming_quota_exceeded_once_a_minute(
    caplog: pytest.LogCaptureFixture,
) -> None:
    app = app_with(
        client=spent(), ip_selector=fixed_ip, block_condition=QUOTA_SPENT["condition"]
    )
    with caplog.at_level("DEBUG", logger="vpndetection"):
        for _ in range(3):
            get(app)
    assert [record.levelname for record in caplog.records] == ["ERROR"], (
        "three requests, one line"
    )
    assert "quota_exceeded" in caplog.records[0].getMessage()


def test_a_failure_that_is_not_quota_exceeded_never_writes_the_line(
    caplog: pytest.LogCaptureFixture,
) -> None:
    for status in (500, 401, 403, 400):
        app = app_with(
            client=serving({"error": "no"}, status=status),
            ip_selector=fixed_ip,
            block_condition={"is_vpn": True},
        )
        with caplog.at_level("DEBUG", logger="vpndetection"):
            _, body = get(app)
        assert body["error"] == "VPNDetectionError" and body["error_kind"] != "quota_exceeded"
    retry = serving({"error": "slow down"}, status=429, headers={"Retry-After": "7"})
    app = app_with(client=retry, ip_selector=fixed_ip, block_condition={"is_vpn": True})
    with caplog.at_level("DEBUG", logger="vpndetection"):
        _, body = get(app)
    assert body["error_kind"] == "rate_limited"
    assert caplog.records == []


def test_a_view_check_judges_a_spent_quota_as_a_failed_lookup() -> None:
    options = {"client": spent(), "ip_selector": fixed_ip}
    assert fetch(fastapi_with(**options), "/guarded")[0] == 200
    closed = fastapi_with({"condition": {"is_vpn": True}, "fail_closed": True}, **options)
    assert fetch(closed, "/guarded")[0] == 403


# The test that matters. Every other assertion here would pass whether or not the
# selector is right, because a direct connection has nothing to confuse.
def test_a_forged_x_forwarded_for_is_ignored_by_default() -> None:
    client = serving({"is_vpn": True})
    _, body = get(app_with(client=client), {"X-Forwarded-For": PUBLIC_IP})
    assert body["ip"] == "127.0.0.1", "client.host is the peer; the header is a forgery"
    assert client.asked == [], "and a bogon is answered locally, so nothing was asked"

    explicit = serving({"is_vpn": True})
    _, body = get(
        app_with(client=explicit, ip_selector=xff_ip_selector()), {"X-Forwarded-For": PUBLIC_IP}
    )
    assert body["ip"] == PUBLIC_IP
    assert explicit.asked == [PUBLIC_IP]


def test_a_header_selector_reads_the_edge_that_writes_it() -> None:
    client = serving({"is_vpn": True})
    _, body = get(
        app_with(client=client, ip_selector=header_ip_selector("CF-Connecting-IP")),
        {"CF-Connecting-IP": "45.83.91.9"},
    )
    assert body["ip"] == "45.83.91.9"
    assert client.asked == ["45.83.91.9"]


def test_depth_counts_trusted_hops_from_the_right() -> None:
    client = serving({"is_vpn": True})
    get(
        app_with(client=client, ip_selector=xff_ip_selector(1)),
        {"X-Forwarded-For": f"{PUBLIC_IP}, 70.41.3.18, 150.172.238.178"},
    )
    assert client.asked == ["150.172.238.178"]


# A repeated header is one list (RFC 9110 5.3): the visitor's own line first, the proxy's second.
# Starlette's TestClient hands the app both lines in the ASGI scope's header list, as uvicorn
# does for a request that carries the header twice, and ``request.headers.get`` returns the
# first of them alone.
def test_a_repeated_x_forwarded_for_is_one_list_the_proxys_entry_last() -> None:
    lines = [("X-Forwarded-For", "9.9.9.9"), ("X-Forwarded-For", PUBLIC_IP)]

    client = serving({"is_vpn": False})
    app = app_with(client=client, ip_selector=xff_ip_selector(1))
    with TestClient(app, client=("127.0.0.1", 12345)) as http:
        response = http.get("/", headers=lines)
    assert response.status_code == 200
    assert response.json()["ip"] == PUBLIC_IP, (
        "depth 1 is the proxy's entry, not the visitor's first line"
    )
    assert client.asked == [PUBLIC_IP]

    # Both lines arrived: one counted past the proxy's is the visitor's, so neither was dropped.
    both = serving({"is_vpn": False})
    app = app_with(client=both, ip_selector=xff_ip_selector(2))
    with TestClient(app, client=("127.0.0.1", 12345)) as http:
        response = http.get("/", headers=lines)
    assert response.json()["ip"] == "9.9.9.9" and both.asked == ["9.9.9.9"]


def test_a_private_client_address_is_answered_locally_and_never_blocks() -> None:
    client = serving({"is_vpn": True})
    status, body = get(
        app_with(
            client=client,
            block_condition={"is_vpn": True},
            ip_selector=lambda request: "10.0.0.7",
        )
    )
    assert status == 200, "local development must not lock you out of your own app"
    assert body["is_bogon"] is True
    assert client.asked == []


def test_a_condition_that_constrains_nothing_is_refused_at_construction() -> None:
    with pytest.raises(ValueError, match="constrains nothing"):
        VPNDetectionMiddleware(
            lambda scope, receive, send: None, block_condition={"is_vpn": False}
        )


def test_a_sync_client_is_refused_by_the_async_middleware() -> None:
    from vpndetection import VPNDetection as SyncClient

    with pytest.raises(TypeError, match="use Core"):
        VPNDetectionMiddleware(lambda scope, receive, send: None, client=SyncClient())


@pytest.mark.parametrize("case", MIDDLEWARE["conditions"], ids=lambda c: c["name"])
def test_corpus_conditions(case: dict[str, Any]) -> None:
    ip = case.get("bogon") or case["body"]["ip"]
    client = serving({k: v for k, v in (case.get("body") or {}).items() if k != "ip"})
    warnings: list[str] = []
    status, body = get(
        app_with(
            client=client,
            ip_selector=lambda _request, ip=ip: ip,
            block_condition=case["condition"],
            on_warn=warnings.append,
        )
    )
    assert status == (403 if case["expect"]["blocked"] else 200), case["why"]
    if not case["expect"]["blocked"]:
        assert_attached(case, body, client, ip)
    reported = [w for w in warnings if "does not include" in w]
    assert len(reported) == (1 if case["expect"]["missing"] else 0), case["why"]
    for member in case["expect"]["missing"]:
        assert member in reported[0], case["why"]


# A capped lookup is a failed one: the base SDK raises quota_exceeded for an answer with
# cap_reached true, so the middleware attaches no answer, evaluates no condition, lets the
# request through unless fail_closed, and logs it at error level at most once a minute.
CAPPED = MIDDLEWARE["capped"]


def capped() -> AsyncVPNDetection:
    return serving({name: value for name, value in CAPPED["body"].items() if name != "ip"})


def test_a_capped_lookup_fails_open_with_nothing_attached_and_no_condition_evaluated() -> None:
    warnings: list[str] = []
    status, body = get(
        app_with(
            client=capped(),
            ip_selector=fixed_ip,
            block_condition=CAPPED["condition"],
            on_warn=warnings.append,
        )
    )
    assert status == 200, "it fails open"
    assert body["attached"] is True and body["has_result"] is False, "nothing attached"
    assert body["error_kind"] == "quota_exceeded"
    assert warnings == [], (
        "the condition on is_vpn was not evaluated, so no plan gap is reported"
    )


def test_a_capped_lookup_is_refused_under_fail_closed() -> None:
    status, body = get(
        app_with(
            client=capped(),
            ip_selector=fixed_ip,
            block_condition=CAPPED["condition"],
            fail_closed=True,
        )
    )
    assert status == 403
    assert body == {"error": "access denied"}


def test_a_capped_lookup_logs_at_error_level_naming_quota_exceeded_once_a_minute(
    caplog: pytest.LogCaptureFixture,
) -> None:
    app = app_with(client=capped(), ip_selector=fixed_ip, block_condition=CAPPED["condition"])
    with caplog.at_level("DEBUG", logger="vpndetection"):
        for _ in range(3):
            get(app)
    assert [record.levelname for record in caplog.records] == ["ERROR"], (
        "three requests, one line"
    )
    assert "quota_exceeded" in caplog.records[0].getMessage()


def test_a_view_check_judges_a_capped_lookup_as_a_failed_one() -> None:
    options = {"client": capped(), "ip_selector": fixed_ip}
    assert fetch(fastapi_with(**options), "/guarded")[0] == 200
    closed = fastapi_with({"condition": {"is_vpn": True}, "fail_closed": True}, **options)
    assert fetch(closed, "/guarded")[0] == 403


def fastapi_with(guard: dict[str, Any] | None = None, **options: Any) -> FastAPI:
    """A FastAPI app with the middleware, whose ``/guarded`` depends on
    ``block_if(**guard)`` and ``/`` on nothing."""
    app = FastAPI()
    # A default rather than Annotated: under postponed annotations FastAPI resolves an
    # annotation in module globals, where this per-app dependency does not live.
    check = block_if(**(guard or {"condition": {"is_vpn": True}}))
    app.add_api_route("/", index)

    @app.get("/guarded")
    async def guarded(found: Any = Depends(check)) -> dict[str, Any]:  # noqa: B008
        return {"attached": found is not None, "ip": found.ip if found else None}

    app.add_middleware(VPNDetectionMiddleware, **options)
    return app


def fetch(app: Any, url: str) -> tuple[int, dict[str, Any]]:
    with TestClient(app, client=("127.0.0.1", 12345)) as client:
        response = client.get(url)
    return response.status_code, response.json()


def test_block_if_refuses_only_the_endpoint_that_depends_on_it() -> None:
    vpn = serving({"is_vpn": True, "vpn": {"provider": "nordvpn"}})
    app = fastapi_with(client=vpn, ip_selector=fixed_ip)
    status, body = fetch(app, "/guarded")
    assert status == 403
    assert body == {"detail": "access denied"}
    status, body = fetch(app, "/")
    assert status == 200, "the middleware itself has no condition, so other endpoints are open"
    assert body["is_vpn"] is True
    assert vpn.asked == [PUBLIC_IP, PUBLIC_IP], "one lookup per request, none by the dependency"

    clean = serving({"is_vpn": False, "vpn": {}})
    status, body = fetch(fastapi_with(client=clean, ip_selector=fixed_ip), "/guarded")
    assert status == 200
    assert body == {"attached": True, "ip": PUBLIC_IP}, "the dependency hands over the answer"


def test_block_if_takes_its_status_and_detail() -> None:
    vpn = serving({"is_vpn": True, "vpn": {"provider": "nordvpn"}})
    guard = {"condition": {"is_vpn": True}, "status_code": 451, "detail": "not from a VPN"}
    status, body = fetch(fastapi_with(guard, client=vpn, ip_selector=fixed_ip), "/guarded")
    assert status == 451
    assert body == {"detail": "not from a VPN"}


def test_block_if_lets_a_skipped_request_through() -> None:
    vpn = serving({"is_vpn": True})
    app = fastapi_with(client=vpn, ip_selector=fixed_ip, skip=lambda request: True)
    status, body = fetch(app, "/guarded")
    assert status == 200
    assert body == {"attached": False, "ip": None}
    assert vpn.asked == []


def test_block_if_fails_open_unless_told_to_fail_closed() -> None:
    failing = serving({"error": "boom"}, status=500)
    status, _ = fetch(fastapi_with(client=failing, ip_selector=fixed_ip), "/guarded")
    assert status == 200

    guard = {"condition": {"is_vpn": True}, "fail_closed": True}
    status, body = fetch(fastapi_with(guard, client=failing, ip_selector=fixed_ip), "/guarded")
    assert status == 403
    assert body == {"detail": "access denied"}


def test_block_if_without_the_middleware_is_an_error() -> None:
    app = FastAPI()
    check = block_if({"is_vpn": True})

    @app.get("/guarded")
    async def guarded(found: Any = Depends(check)) -> None:  # noqa: B008
        return None

    with pytest.raises(RuntimeError, match="add VPNDetectionMiddleware"):
        fetch(app, "/guarded")


def test_block_if_refuses_a_condition_that_constrains_nothing() -> None:
    with pytest.raises(ValueError, match="constrains nothing"):
        block_if({"is_vpn": False})


def test_block_if_warns_once() -> None:
    free = serving({"is_vpn": True})
    warnings: list[str] = []
    guard = {"condition": {"is_hosting": True}, "on_warn": warnings.append}
    app = fastapi_with(guard, client=free, ip_selector=fixed_ip)
    fetch(app, "/guarded")
    fetch(app, "/guarded")
    assert len(warnings) == 1
    assert warnings[0].startswith("block_if names is_hosting")


@pytest.mark.parametrize("case", MIDDLEWARE["conditions"], ids=lambda c: c["name"])
def test_corpus_conditions_through_block_if(case: dict[str, Any]) -> None:
    ip = case.get("bogon") or case["body"]["ip"]
    client = serving({k: v for k, v in (case.get("body") or {}).items() if k != "ip"})
    warnings: list[str] = []
    app = fastapi_with(
        {"condition": case["condition"], "on_warn": warnings.append},
        client=client,
        ip_selector=lambda _request, ip=ip: ip,
    )
    status, body = fetch(app, "/guarded")
    assert status == (403 if case["expect"]["blocked"] else 200), case["why"]
    if not case["expect"]["blocked"]:
        assert body == {"attached": True, "ip": ip}, case["why"]
        assert client.asked == ([] if "bogon" in case else [ip]), case["why"]
    reported = [w for w in warnings if "does not include" in w]
    assert len(reported) == (1 if case["expect"]["missing"] else 0), case["why"]
    for member in case["expect"]["missing"]:
        assert member in reported[0], case["why"]


# Built exactly as the README builds it: an API key and nothing else. Every other test hands
# the middleware a client, so none of them could see a core that cannot start from a key
# alone. The test client's loopback peer is a bogon, answered with no request.
def test_the_middleware_starts_the_way_the_readme_builds_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("VPNDETECTION_API_KEY", "a-key")
    status, body = get(app_with(api_key=os.environ["VPNDETECTION_API_KEY"]))

    assert status == 200
    assert body["attached"] is True
    assert body["is_bogon"] is True
    assert body["error"] is None


# The README's middleware again, served a PUBLIC peer with a forged X-Forwarded-For: the key must
# reach the API, and the socket address must be the one looked up. The test above is answered
# with no request, so it passed with the key dropped. httpx's own transport answers for the
# API's host alone, so nothing leaves the machine. The request names the library, which is
# vpndetection's own version and not this package's.
def test_the_readme_middleware_sends_its_key_for_a_public_peer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: list[tuple[str, str | None, str | None]] = []

    async def handle(
        _transport: httpx.AsyncHTTPTransport, request: httpx.Request
    ) -> httpx.Response:
        if request.url.host != "api.vpndetection.io":
            raise httpx.ConnectError("only the API's host answers here", request=request)
        sent.append(
            (
                request.url.path,
                request.headers.get("Authorization"),
                request.headers.get("User-Agent"),
            )
        )
        return httpx.Response(200, json={"ip": PUBLIC_IP, "is_vpn": True})

    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", handle)
    monkeypatch.setenv("VPNDETECTION_API_KEY", "a-key")
    app = app_with(api_key=os.environ["VPNDETECTION_API_KEY"])
    with TestClient(app, client=(PUBLIC_IP, 12345)) as client:
        response = client.get("/", headers={"X-Forwarded-For": "1.1.1.1"})
    status, body = response.status_code, response.json()

    assert status == 200
    assert body["ip"] == PUBLIC_IP, "the socket peer is looked up; the header is a forgery"
    assert body["error"] is None and body["is_vpn"] is True
    assert len(sent) == 1 and sent[0][0].endswith(PUBLIC_IP)
    assert sent[0][1] == "Bearer a-key"
    assert sent[0][2] == f"vpndetection-python/{vpndetection.__version__}"


GOOGLEBOT = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"


def api_answering(
    monkeypatch: pytest.MonkeyPatch, verdicts: dict[str, str] | None
) -> list[str | None]:
    """The API's host, answering every lookup as a match for ``{"is_hosting": True}`` and,
    for a sent agent, with the verdict ``verdicts`` holds for it (None: no verdict, as
    the free plan's answers). Returns the ``user_agent`` each lookup sent."""
    sent: list[str | None] = []

    async def handle(
        _transport: httpx.AsyncHTTPTransport, request: httpx.Request
    ) -> httpx.Response:
        if request.url.host != "api.vpndetection.io":
            raise httpx.ConnectError("only the API's host answers here", request=request)
        agent = request.url.params.get("user_agent")
        sent.append(agent)
        body: dict[str, Any] = {
            "ip": request.url.path.lstrip("/"),
            "is_vpn": False,
            "is_hosting": True,
        }
        if agent and verdicts is not None:
            verdict = verdicts.get(agent, "not_bot")
            body["user_agent"] = {"agent": "Googlebot", "kind": "bot", "verdict": verdict}
        return httpx.Response(200, json=body)

    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", handle)
    monkeypatch.setenv("VPNDETECTION_API_KEY", "a-key")
    return sent


def visit_bodies(
    app: Any, *requests: tuple[str | None, str, str]
) -> list[tuple[int, dict[str, Any]]]:
    """Each (User-Agent, path, peer) through one app, answering each status and the view's
    account of what the middleware attached."""
    seen: list[tuple[int, dict[str, Any]]] = []
    for user_agent, url, peer in requests:
        with TestClient(app, client=(peer, 12345)) as client:
            # The test client sends a User-Agent of its own unless told otherwise.
            client.headers.pop("User-Agent", None)
            headers = {} if user_agent is None else {"User-Agent": user_agent}
            response = client.get(url, headers=headers)
            seen.append((response.status_code, response.json()))
    return seen


def visit(app: Any, *requests: tuple[str | None, str, str]) -> list[int]:
    """Each (User-Agent, path, peer) through one app, answering each status."""
    return [status for status, _ in visit_bodies(app, *requests)]


def readme_app(**options: Any) -> FastAPI:
    """The README's build, plus ``options``, with ``/guarded`` depending on
    ``block_if({"is_hosting": True})``."""
    return fastapi_with(
        {"condition": {"is_hosting": True}},
        api_key=os.environ["VPNDETECTION_API_KEY"],
        **options,
    )


def test_allow_bots_sends_the_requests_own_user_agent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent = api_answering(monkeypatch, {GOOGLEBOT: "verified"})

    visit(
        readme_app(allow_bots=True),
        (GOOGLEBOT, "/", PUBLIC_IP),
        ("", "/", "45.83.91.2"),
        (None, "/", "45.83.91.3"),
    )

    assert sent == [GOOGLEBOT, None, None], "an empty or absent header sent an agent"


def test_without_allow_bots_no_user_agent_is_sent(monkeypatch: pytest.MonkeyPatch) -> None:
    sent = api_answering(monkeypatch, {GOOGLEBOT: "verified"})

    statuses = visit(
        readme_app(block_condition={"is_hosting": True}), (GOOGLEBOT, "/", PUBLIC_IP)
    )

    assert sent == [None]
    assert statuses == [403]


@pytest.mark.parametrize(
    ("verdict", "status"), [("verified", 200), ("spoofed", 403), ("not_bot", 403)]
)
@pytest.mark.parametrize("url", ["/", "/guarded"])
def test_a_verified_crawler_passes_a_condition_it_meets_and_no_other_does(
    monkeypatch: pytest.MonkeyPatch, url: str, verdict: str, status: int
) -> None:
    api_answering(monkeypatch, {GOOGLEBOT: verdict})
    options: dict[str, Any] = {"allow_bots": True}
    if url == "/":
        options["block_condition"] = {"is_hosting": True}

    [(got, body)] = visit_bodies(readme_app(**options), (GOOGLEBOT, url, PUBLIC_IP))
    assert got == status
    if verdict == "verified":
        assert body["attached"] is True and body["ip"] == PUBLIC_IP
        if url == "/":
            assert body["has_result"] is True and body["error"] is None
            assert body["verdict"] == "verified" and body["crawler"] is True


def test_a_condition_naming_the_verdict_refuses_a_forged_crawler(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    api_answering(monkeypatch, {GOOGLEBOT: "spoofed"})
    app = readme_app(allow_bots=True, block_condition={"user_agent": {"verdict": "spoofed"}})

    assert visit(app, (GOOGLEBOT, "/", PUBLIC_IP)) == [403]


def test_an_answer_without_a_verdict_warns_once(monkeypatch: pytest.MonkeyPatch) -> None:
    sent = api_answering(monkeypatch, None)
    warnings: list[str] = []
    app = readme_app(allow_bots=True, on_warn=warnings.append)

    visit(app, (GOOGLEBOT, "/", PUBLIC_IP), (GOOGLEBOT, "/", "45.83.91.2"))

    assert sent == [GOOGLEBOT, GOOGLEBOT]
    assert len([w for w in warnings if "user_agent verdict" in w]) == 1, warnings


@pytest.mark.parametrize("url", ["/", "/guarded"])
@pytest.mark.parametrize("action", ["raise", "warn"])
@pytest.mark.parametrize("peer", ["127.0.0.1", "10.0.0.1", "::1"])
def test_a_bogon_peer_with_a_crawlers_agent_is_no_plan_gap(
    monkeypatch: pytest.MonkeyPatch, peer: str, action: str, url: str
) -> None:
    # Local development behind no proxy. This is NOT the public-peer test above: the peer is
    # answered locally, so the question is only that no plan gap is reported for it.
    sent = api_answering(monkeypatch, {GOOGLEBOT: "spoofed"})
    warnings: list[str] = []
    forged = {"user_agent": {"verdict": "spoofed"}}
    options: dict[str, Any] = {
        "allow_bots": True,
        "on_missing_field": action,
        "on_warn": warnings.append,
    }
    if url == "/":
        options["block_condition"] = forged
    app = fastapi_with(
        {"condition": forged, "on_missing_field": "raise"},
        api_key=os.environ["VPNDETECTION_API_KEY"],
        **options,
    )

    [(status, body)] = visit_bodies(app, (GOOGLEBOT, url, peer))
    assert status == 200
    assert body["attached"] is True and body["ip"] == peer
    if url == "/":
        assert body["is_bogon"] is True and body["has_result"] is True and body["error"] is None
    assert sent == [], "a bogon reached the API"
    assert [w for w in warnings if "does not include" in w] == []
