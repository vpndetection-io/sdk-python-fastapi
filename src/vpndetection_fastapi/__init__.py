"""Official FastAPI and Starlette middleware for the VPNDetection API.

Classifies the visitor behind each request and hangs the answer off
``request.state.vpndetection``, where your endpoints can read it. Blocking is opt-in, for
every endpoint or, in FastAPI, for one with the :func:`block_if` dependency.

    from fastapi import FastAPI
    from vpndetection_fastapi import VPNDetectionMiddleware

    app = FastAPI()
    app.add_middleware(VPNDetectionMiddleware, api_key=os.environ["VPNDETECTION_API_KEY"])

Pure ASGI, so this covers Starlette and Litestar too, not only FastAPI. The
framework-agnostic half lives in ``vpndetection.middleware``.
"""

from __future__ import annotations

import asyncio
import inspect
import logging
import sys
from collections.abc import Awaitable, Callable
from typing import Any, TypedDict, Unpack, cast

from starlette.exceptions import HTTPException, WebSocketException
from starlette.requests import HTTPConnection, Request
from starlette.responses import JSONResponse, Response
from starlette.types import ASGIApp, Receive, Scope, Send
from vpndetection import AsyncVPNDetection, VPNDetection
from vpndetection.middleware import (
    AsyncCore,
    Conditions,
    Guard,
    IpSelector,
    Lookup,
    MissingFieldAction,
    Options,
    RequestView,
    Selectors,
    bind_selectors,
)

__all__ = [
    "VPNDetectionMiddleware",
    "block_if",
    "default_ip_selector",
    "header_ip_selector",
    "lookup",
    "xff_ip_selector",
]

__version__ = "3.0.15"

# Set on a request ``skip`` claimed, so block_if can tell it from one the middleware
# never saw.
_SKIPPED = "_vpndetection_skipped"

# What the first WebSocket to pass under a ``block_condition`` is warned of.
_WEBSOCKET_UNCHECKED = (
    "a WebSocket connection was not checked: this middleware looks up HTTP requests only, so "
    "block_condition refuses no WebSocket"
)

_log = logging.getLogger("vpndetection")


def _header(request: Request, name: str) -> str | None:
    # A repeated header is one list (RFC 9110 5.3): every line, joined, so a visitor's own
    # ``X-Forwarded-For`` line cannot stand in front of the proxy's. ``get`` returns the first.
    lines = request.headers.getlist(name)
    return ", ".join(lines) if lines else None


_SELECTORS: Selectors[Request] = bind_selectors(
    lambda request: RequestView(
        header=lambda name: _header(request, name),
        framework_ip=lambda: request.client.host if request.client else None,
    )
)

#: ``request.client.host``. uvicorn reads proxy headers into it by default, but only
#: from a peer ``--forwarded-allow-ips`` trusts, which defaults to ``127.0.0.1,::1``.
#:
#: Behind a proxy anywhere else, every visitor looks like the proxy, usually a private
#: address that is answered locally, so nobody is flagged and the private-address
#: warning is the only sign. Pass ``--forwarded-allow-ips=<your proxy's address or
#: subnet>``, never ``*``, which takes the left-most ``X-Forwarded-For`` entry a visitor
#: can forge, or use :func:`header_ip_selector`.
default_ip_selector: IpSelector[Request] = _SELECTORS.default

#: An address from ``X-Forwarded-For``.
#:
#: The LEFT-MOST entry (``depth`` 0) is whatever the caller sent, because proxies
#: append to this header. It is only trustworthy when an edge you control overwrites
#: it. When you know how many proxies sit in front, count from the right:
#: ``xff_ip_selector(1)`` is the address your nearest proxy saw.
xff_ip_selector = _SELECTORS.xff

#: An address from a single-value header your edge writes -
#: ``header_ip_selector("CF-Connecting-IP")`` behind Cloudflare. Falls back to
#: ``request.client.host`` when the header is absent.
header_ip_selector = _SELECTORS.header


def lookup(request: HTTPConnection) -> Lookup | None:
    """What the middleware found out about this visitor.

    None when the middleware has not run for this route, when ``skip`` claimed it, and on a
    WebSocket, which is never looked up.
    """
    return getattr(request.state, "vpndetection", None)


def block_if(
    condition: Conditions,
    *,
    status_code: int = 403,
    detail: Any = "access denied",
    fail_closed: bool = False,
    on_missing_field: MissingFieldAction = "warn",
    on_warn: Callable[[str], None] | None = None,
) -> Callable[[HTTPConnection], Awaitable[Lookup | None]]:
    """A FastAPI dependency refusing one endpoint to a visitor matching ``condition``.

    The middleware's ``block_condition`` refuses on every endpoint; this refuses on the
    path operations, routers or apps that depend on it, with an ``HTTPException`` of
    ``status_code`` and ``detail``::

        @app.get("/checkout", dependencies=[Depends(block_if({"is_vpn": True}))])
        async def checkout(): ...

    As a parameter it hands the endpoint the answer, or None for a request ``skip``
    claimed. It judges the answer the middleware already attached, so the visitor is not
    looked up again, and a member your plan does not serve is reported once, as the
    middleware's own condition reports it. A condition that constrains nothing is
    refused when the dependency is built.

    A request ``skip`` claimed carries no answer and reaches the endpoint, and so does
    one whose lookup failed unless you set ``fail_closed``. A request the middleware
    never saw raises ``RuntimeError``: a check that silently never ran would be worse
    than none.

    The middleware looks no WebSocket up, so on a WebSocket route this raises
    ``RuntimeError`` too, unless your own code attached a :class:`Lookup` as
    ``websocket.state.vpndetection``. One it refuses is closed with code 1008 before it is
    accepted, with ``detail`` as the reason.
    """
    guard = Guard(
        condition,
        fail_closed=fail_closed,
        on_missing_field=on_missing_field,
        on_warn=on_warn,
        name="block_if",
    )

    # An HTTPConnection is what a route of either kind can hand a dependency. A Request
    # would fail every WebSocket route with a TypeError that names no cause.
    async def dependency(request: HTTPConnection) -> Lookup | None:
        websocket = request.scope["type"] == "websocket"
        found = lookup(request)
        if found is None:
            if getattr(request.state, _SKIPPED, False):
                return None
            if websocket:
                raise RuntimeError(
                    "vpndetection: block_if cannot judge a WebSocket, since "
                    "VPNDetectionMiddleware looks up HTTP requests only; take block_if off "
                    "the WebSocket route"
                )
            raise RuntimeError(
                "vpndetection: block_if found no answer on this request; add "
                "VPNDetectionMiddleware to the app"
            )
        if guard.blocks(found):
            if websocket:
                raise WebSocketException(code=1008, reason=str(detail))
            raise HTTPException(status_code=status_code, detail=detail)
        return found

    return dependency


class _Options(TypedDict, total=False):
    """What :class:`vpndetection.middleware.Options` takes, for a type checker: with
    ``**options: Any``, Starlette refused the class in ``add_middleware``."""

    client: VPNDetection | AsyncVPNDetection | None
    api_key: str | None
    base_url: str | None
    timeout: float | None
    retries: float | None
    ip_selector: IpSelector[Request] | None
    block_condition: Conditions | None
    fail_closed: bool
    on_missing_field: MissingFieldAction
    skip: Callable[[Request], bool] | None
    on_warn: Callable[[str], None] | None
    allow_bots: bool


class VPNDetectionMiddleware:
    """Classify the visitor, and optionally refuse the request.

    Takes everything :class:`vpndetection.middleware.Options` does, plus ``on_blocked``.
    ``allow_bots=True`` sends the request's own ``User-Agent`` with its lookup and never
    refuses a crawler the answer verifies, here or in :func:`block_if`.

    A lookup that fails - network, a spent quota, an outage of ours - lets the request
    through and records why on ``lookup(request).error``, unless you set ``fail_closed``. A
    spent quota is ``quota_exceeded`` with no answer attached; an answer carrying
    ``cap_reached`` true fails the same way, and is logged at error level at most once a
    minute.

    A WebSocket is never looked up, and the first to pass under a ``block_condition`` is
    warned of.

    An option that cannot work raises where the middleware is built. Starlette and FastAPI
    build it as the server starts, so there the start is failed with the reason, and where no
    startup runs, every request raises it.

    Written as raw ASGI rather than on ``BaseHTTPMiddleware``, which wraps the response
    in a streaming bridge that breaks background tasks and server-sent events - a cost
    no middleware that only reads the request should impose.
    """

    def __init__(
        self,
        app: ASGIApp,
        *,
        on_blocked: Callable[[Request, Lookup], Response | Awaitable[Response]] | None = None,
        **options: Unpack[_Options],
    ) -> None:
        self.app = app
        self._broken: Exception | None = None
        self._websocket_warned = False
        try:
            _check_on_blocked(on_blocked)
            self._on_blocked = on_blocked or _refuse
            settings: Options[Request] = Options(**options)
            self._core: AsyncCore[Request] = AsyncCore(
                settings, default_ip_selector, _user_agent
            )
            self._on_warn = settings.on_warn
            self._warn_timeout = 2.5 if settings.timeout is None else settings.timeout
        except Exception as error:
            # Starlette builds a middleware inside the first call it serves, and uvicorn
            # swallows what that raises: it started, and answered every request with a 500.
            # Held, so __call__ can fail the start. Built by hand, it raises here.
            if not _built_by_starlette(sys._getframe(1).f_code.co_name):
                raise
            self._broken = error

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if self._broken is not None:
            if scope["type"] == "lifespan":
                await receive()
                reason = f"{type(self._broken).__name__}: {self._broken}"
                await send({"type": "lifespan.startup.failed", "message": reason})
            raise self._broken.with_traceback(None)
        if scope["type"] == "websocket":
            await self._warn_websocket()
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        request = Request(scope, receive=receive)
        found = await self._core.evaluate(request)
        if found is None:
            setattr(request.state, _SKIPPED, True)
            await self.app(scope, receive, send)
            return
        # request.state is backed by scope["state"], so this reaches the Request the
        # endpoint builds later over the same scope even though it is a different
        # object.
        request.state.vpndetection = found
        if found.blocked:
            response = self._on_blocked(request, found)
            if response is not None and not isinstance(response, Response):
                response = await response
            if response is None:
                # One that only logs, or forgets its return: the request stays refused.
                response = _refuse(request, found)
            await response(scope, receive, send)
            return
        await self.app(scope, receive, send)

    async def _warn_websocket(self) -> None:
        if self._websocket_warned or not self._core.blocking:
            return
        self._websocket_warned = True
        if self._on_warn is not None:
            try:
                said = cast("Callable[[str], object]", self._on_warn)(_WEBSOCKET_UNCHECKED)
                # An ``async def`` one, which the core awaits too. A task or a future runs
                # by itself.
                if inspect.isawaitable(said) and not asyncio.isfuture(said):
                    async with asyncio.timeout(self._warn_timeout):
                        await said
                return
            except asyncio.CancelledError:
                task = asyncio.current_task()
                # The connection's own cancellation, not one ``on_warn`` raised by itself.
                if task is not None and task.cancelling():
                    _log.warning("%s", _WEBSOCKET_UNCHECKED)
                    raise
                _log.exception("on_warn failed, so its warning goes to the log")
            except Exception:  # noqa: BLE001 - a warning sink must never fail the connection
                _log.exception("on_warn failed, so its warning goes to the log")
        _log.warning("%s", _WEBSOCKET_UNCHECKED)


def _built_by_starlette(caller: str) -> bool:
    """Whether the constructor was called by Starlette's lazy build of an app's middleware,
    which happens while the server runs, rather than by code of the application's."""
    if caller != "build_middleware_stack":
        return False
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return False
    return True


def _check_on_blocked(on_blocked: object) -> None:
    """Refuse an ``on_blocked`` that cannot be called with a request and its answer where it
    is set: left in place, it raised out of every request it should have refused. A response
    can be called too, as an ASGI app, so it is refused by its type."""
    if on_blocked is not None and (
        isinstance(on_blocked, Response) or not callable(on_blocked)
    ):
        raise TypeError(
            "vpndetection: on_blocked must be callable with the request and its answer, or "
            f"None to leave it unset, not {type(on_blocked).__name__}"
        )


def _user_agent(request: Request) -> str | None:
    return request.headers.get("User-Agent")


def _refuse(_request: Request, _lookup: Lookup) -> Response:
    return JSONResponse({"error": "access denied"}, status_code=403)
