"""What the README tells a reader to write holds."""

from __future__ import annotations

import pathlib
import re
from typing import Any

import httpx
import pytest
from fastapi import Depends, FastAPI, WebSocket
from mypy import api
from starlette.testclient import TestClient
from vpndetection import AsyncVPNDetection

from vpndetection_fastapi import VPNDetectionMiddleware

README = (pathlib.Path(__file__).parent.parent / "README.md").read_text()


def test_the_registration_line_passes_a_type_check(tmp_path: pathlib.Path) -> None:
    consumer = tmp_path / "consumer.py"
    consumer.write_text(
        "from fastapi import FastAPI\n"
        "from starlette.middleware import Middleware\n"
        "from vpndetection_fastapi import VPNDetectionMiddleware\n"
        "\n"
        "app = FastAPI()\n"
        'app.add_middleware(VPNDetectionMiddleware, api_key="k", allow_bots=True)\n'
        'Middleware(VPNDetectionMiddleware, api_key="k", block_condition={"is_vpn": True})\n'
    )

    out, err, status = api.run(
        ["--strict", "--cache-dir", str(tmp_path / "cache"), str(consumer)]
    )

    assert status == 0, out + err


def the_readmes_check() -> Any:
    [block] = [
        code
        for code in re.findall(r"```python\n(.*?)```", README, re.DOTALL)
        if "def refuse_unchecked_crawlers" in code
    ]
    names: dict[str, Any] = {}
    exec(block, names)  # noqa: S102 - our own README
    return names["refuse_unchecked_crawlers"]


@pytest.mark.parametrize(
    ("served", "status"),
    [(True, 403), (False, 200)],
    ids=["spoofed", "no-crawler-fields"],
)
def test_the_readmes_check_after_four_agents(served: bool, status: int) -> None:
    async def spoofed(request: httpx.Request) -> httpx.Response:
        verdict = {"agent": "Googlebot", "kind": "search_engine", "verdict": "spoofed"}
        body: dict[str, Any] = {"ip": request.url.path.lstrip("/"), "is_vpn": False}
        if served:
            body["bot"] = {"verified": False}
            if "user_agent" in request.url.params:
                body["user_agent"] = verdict
        return httpx.Response(200, json=body)

    app = FastAPI(dependencies=[Depends(the_readmes_check())])
    app.add_middleware(
        VPNDetectionMiddleware,
        client=AsyncVPNDetection("k_1", transport=httpx.MockTransport(spoofed)),
        ip_selector=lambda _: "45.83.91.1",
        allow_bots=True,
        block_condition={"user_agent": {"verdict": "spoofed"}},
    )
    app.get("/")(lambda: {"served": True})

    with TestClient(app) as client:
        statuses = [
            client.get("/", headers={"user-agent": f"Googlebot/{n}"}).status_code
            for n in range(6)
        ]
        browser = client.get("/", headers={"user-agent": "Mozilla/5.0"}).status_code

    assert statuses == [status] * 6
    assert browser == 200


def test_the_readmes_check_leaves_a_private_address_and_a_websocket_alone() -> None:
    app = FastAPI(dependencies=[Depends(the_readmes_check())])
    app.add_middleware(
        VPNDetectionMiddleware, ip_selector=lambda _: "10.0.0.5", allow_bots=True
    )
    app.get("/")(lambda: {"served": True})

    @app.websocket("/ws")
    async def socket(websocket: WebSocket) -> None:
        await websocket.accept()
        await websocket.send_text("open")

    with TestClient(app) as client:
        assert client.get("/", headers={"user-agent": "Uptime-Kuma/1.23"}).status_code == 200
        with client.websocket_connect("/ws", headers={"user-agent": "Googlebot/1"}) as ws:
            assert ws.receive_text() == "open"
