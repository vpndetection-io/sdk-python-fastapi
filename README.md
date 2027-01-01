# [<img src="https://s3.vpndetection.io/vpndetection-public/brand/mark.svg" alt="VPNDetection" height="28"/>](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-python-fastapi) VPNDetection FastAPI Middleware

[![PyPI](https://img.shields.io/pypi/v/vpndetection-fastapi.svg)](https://pypi.org/project/vpndetection-fastapi/)
[![license](https://img.shields.io/pypi/l/vpndetection-fastapi.svg)](LICENSE)

VPN, Tor and proxy checks for FastAPI: middleware that attaches an answer to each request, and a dependency that refuses on one endpoint. The official package of [VPNDetection](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-python-fastapi) for FastAPI, written as plain ASGI, so the middleware serves Starlette and Litestar as well.

## Getting Started

```bash
pip install vpndetection-fastapi
```

This needs Python 3.11 or newer, and `VPNDETECTION_API_KEY` set to an API key, which [costs nothing](https://app.vpndetection.io/auth/signup?utm_source=readme&utm_medium=referral&utm_campaign=sdk-python-fastapi) and takes no card.

Gift cards get stolen by guessing. A script asks for one balance after another until a card has money on it, and it changes its address before you have counted its tries. So this endpoint gives an address that hides somebody one try, where others get five:

```python
import logging
import os
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Request
from vpndetection_fastapi import VPNDetectionMiddleware, lookup

log = logging.getLogger(__name__)
app = FastAPI()
app.add_middleware(VPNDetectionMiddleware, api_key=os.environ["VPNDETECTION_API_KEY"])


async def decide(request: Request) -> str:
    found = lookup(request)
    if found is None or found.result is None:
        log.error("shopper not checked: %r", found.error if found else "skipped")
        return "record"
    if found.result.is_relay:
        return "allow"
    if found.result.is_tor:
        return "refuse"
    return "limit" if found.result.is_vpn else "allow"


Decision = Annotated[str, Depends(decide)]


@app.get("/gift-cards/{number}/balance")
async def balance(number: str, decision: Decision):
    if decision == "refuse":
        raise HTTPException(403, "Ask for your balance in one of our shops.")
    # Count each address's tries on your side. The page only needs to know the number.
    tries = 1 if decision == "limit" else 5
    return {"card": number, "captcha_after": tries, "checked": decision != "record"}
```

The middleware has done the lookup before the endpoint starts, and `decide` turns it into a word. Any endpoint can now declare `decision: Decision` and never touch a flag. `is_relay` is asked first, for the shopper on an iPhone with iCloud Private Relay. `"record"` covers the request nobody could look up, and the log says why.

To see it at work, let the test client come from Mullvad in Sydney:

```python
from fastapi.testclient import TestClient

with TestClient(app, client=("103.214.20.88", 50000)) as client:
    print(client.get("/gift-cards/6006/balance").json())
```

```text
{'card': '6006', 'captcha_after': 1, 'checked': True}
```

A test suite can share one app among its `TestClient`s.

## Tell uvicorn about your proxy

The address comes from `request.client.host`, and uvicorn fills that in. It believes `X-Forwarded-For` from its own machine and from nobody else, so nginx beside it works without a setting, while nginx in another container or a load balancer doesn't. Every shopper then has the proxy's private address, which counts as clean, and one warning in the log is all you see. (From a CDN's public address you don't get the warning either.) Name the proxy's address or network:

```bash
uvicorn shop:app --forwarded-allow-ips=172.28.5.0/28
```

`fastapi run` takes the same option, and so does gunicorn when it runs uvicorn's workers. All three read `FORWARDED_ALLOW_IPS` from the environment.

**Don't write `*` there.** It makes uvicorn believe everyone and take the first entry of the header, which the visitor writes: somebody on Tor sends `X-Forwarded-For: 1.1.1.1` and is looked up as `1.1.1.1`. Behind a Unix socket uvicorn has no address to compare, so leave the option out and count proxies from the right with `ip_selector=xff_ip_selector(1)`. For a CDN with its own header there is `header_ip_selector("CF-Connecting-IP")`, safe only while the CDN is the one road to your app. Both come from `vpndetection_fastapi`, and [The visitor's address](https://docs.vpndetection.io/get-started/visitor-address?utm_source=readme&utm_medium=referral&utm_campaign=sdk-python-fastapi) explains the choice.

## Refuse with a dependency

An endpoint that wants no Tor at all says so in its decorator, and a router says it for everything in it:

```python
from fastapi import APIRouter
from vpndetection_fastapi import block_if

no_tor = Depends(block_if({"is_tor": True}, detail="Not available over Tor"))


@app.post("/gift-cards/{number}/redeem", dependencies=[no_tor])
async def redeem(number: str): ...


staff = APIRouter(prefix="/staff", dependencies=[no_tor])
```

The visitor gets an `HTTPException`, so your own handler for those applies: `403` unless you pass `status_code`. The dependency makes no lookup of its own, and raises an error in an app without the middleware. As a parameter, it hands the endpoint what `lookup(request)` returns.

Write a condition as the piece of an answer you don't want. All of `{"is_vpn": True, "location": {"country": "AU"}}` must be true, any one of the list `[{"is_tor": True}, {"is_vpn": True}]` is enough, and `{"is_dcproxy": True, "dcproxy": {"hits": {"gte": 5}}}` compares a number, on a plan that answers those fields. What it can't express is an exception, because `False` is skipped over; write that in `decide`. [More conditions](https://docs.vpndetection.io/get-started/web-apps?utm_source=readme&utm_medium=referral&utm_campaign=sdk-python-fastapi).

`block_condition=` on the middleware refuses on every path, before FastAPI looks for an endpoint. Its answer is `{"error": "access denied"}`, or whatever `Response` your `on_blocked(request, found)` returns, awaited if need be.

## Add CORS after it

In FastAPI the middleware you add last runs first. If `CORSMiddleware` was added earlier, a refusal by `block_condition` leaves without CORS headers, and the browser tells your frontend about a CORS error where there was a `403`. This order is right, and it answers preflight requests without a lookup:

```python
from fastapi.middleware.cors import CORSMiddleware

app.add_middleware(
    VPNDetectionMiddleware,
    api_key=os.environ["VPNDETECTION_API_KEY"],
    block_condition={"is_tor": True},
)
app.add_middleware(CORSMiddleware, allow_origins=["https://shop.example"])
```

## Paths it should leave alone

The middleware looks up every HTTP request, `/docs` and wrong URLs included. Give it `skip=lambda request: not request.url.path.startswith("/gift-cards")` and only those endpoints cost a lookup. What is skipped is also never refused, not even by `block_if`.

WebSockets are never looked up, and the first to get past a `block_condition` is logged. `block_if` can't judge one: on a WebSocket route it raises a `RuntimeError` that says so, while the HTTP routes of the same router work. Use `AsyncVPNDetection` from the [`vpndetection`](https://docs.vpndetection.io/sdks/python?utm_source=readme&utm_medium=referral&utm_campaign=sdk-python-fastapi) library in the handler.

## Crawlers that prove themselves

For pages you want found while servers are kept out, combine `block_condition={"is_hosting": True}` with `allow_bots=True`. The `User-Agent` of a request that claims to be a crawler then goes along with the lookup, and if the crawler's owner vouches for the address, no condition applies to it. With `allow_bots` on, `{"user_agent": {"verdict": "spoofed"}}` works too, and refuses whoever only pretends, for up to four crawler names an address sends in an hour. Past those, the name isn't checked and that rule lets the request by, so also depend on this where it matters:

```python
from fastapi import HTTPException
from starlette.requests import HTTPConnection
from vpndetection.middleware import names_crawler
from vpndetection_fastapi import lookup


def refuse_unchecked_crawlers(request: HTTPConnection) -> None:
    found = lookup(request)
    if found is None or found.result is None or found.result.is_bogon:
        return
    claims = names_crawler(request.headers.get("user-agent", ""))
    bot = found.result.bot
    if claims and found.agent_unsent and bot is not None and not bot.verified:
        raise HTTPException(status_code=403, detail="access denied")
```

The check needs `user_agent` and `bot` from [a paid plan](https://vpndetection.io/pricing?utm_source=readme&utm_medium=referral&utm_campaign=sdk-python-fastapi). Without `bot`, the example leaves the decision to your other rules after the fourth crawler name. A rule on `is_hosting` also refuses most people on a privacy relay, so keep it off the pages they use.

## Requests without an answer

With a slow answer, a revoked key or a used-up quota, the request goes on. `result` is `None` then, and `error` has the exception. `fail_closed=True`, which `block_if` takes too, refuses instead. [The go-live checklist](https://docs.vpndetection.io/get-started/production?utm_source=readme&utm_medium=referral&utm_campaign=sdk-python-fastapi) helps you pick per endpoint.

The `vpndetection` logger reports a failing lookup, each sort once a minute at most: a used-up quota (`quota_exceeded`) and a refused key (`unauthorized` or `forbidden`) as errors, a timeout or a fault on our side as a warning. Have both kinds of error reach a person, since after a key was rotated carelessly every VPN gets five tries again. An address a proxy wrote with its port is read without it. One that can't be read passes with no line, and only `error` says so.

## Latency

The lookup is awaited, so other requests go on meanwhile. It may take 2.5 seconds, is not repeated on failure, and its answer lasts an hour in that worker process. Responses pass through untouched, streams and background tasks included. Past a few million visitors a day, [download the database](https://docs.vpndetection.io/get-started/api-or-database?utm_source=readme&utm_medium=referral&utm_campaign=sdk-python-fastapi) and look them up there.

## Options

| `add_middleware(VPNDetectionMiddleware, ...)` | Default |
| --- | --- |
| `api_key`, or `client` with an `AsyncVPNDetection` you made | |
| `base_url` | our API |
| `ip_selector` | `request.client.host` |
| `skip` | looks every HTTP request up |
| `block_condition`, `on_blocked` | refuses nobody; a JSON `403` |
| `fail_closed` | `False` |
| `allow_bots` | `False` |
| `timeout`, `retries` | `2.5` seconds, `0` |
| `on_missing_field` | `"warn"`, one log line for a condition your plan can't fill; `"raise"` answers `500` instead, `"ignore"` nothing |
| `on_warn` | the `vpndetection` logger |

A misspelled option or an empty condition stops uvicorn as it starts, with the reason in its log. Where no startup runs, as with `--lifespan off` or an app mounted inside another, every request is a `500` instead.

## A flag that is None

It wasn't checked, because your plan leaves it out, and no condition on it will ever match ([which plan answers what](https://docs.vpndetection.io/get-started/plans-and-fields?utm_source=readme&utm_medium=referral&utm_campaign=sdk-python-fastapi#a-missing-field-is-not-false)). The log warns you once of what is missing, down to a detail such as `vpn.confidence`.

```python
found.result.is_hosting  # None on a free key
found.result.is_vpn  # True or False
```

## Other Libraries

There are official VPNDetection client libraries available for many languages including PHP, Python, Go, Java, Ruby, and many popular frameworks such as Django, Rails, and Laravel. See our GitHub at https://github.com/vpndetection-io for more.

## About VPNDetection

VPN Detection API: Accurate anonymity detection identifying VPNs, residential proxies, hosting servers, Tor nodes, CDNs, relays and more.

[<picture><source media="(prefers-color-scheme: dark)" srcset="https://s3.vpndetection.io/vpndetection-public/brand/logo-dark.svg"><img src="https://s3.vpndetection.io/vpndetection-public/brand/logo.svg" alt="VPNDetection" height="40"/></picture>](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-python-fastapi)

## License

This project is licensed under the [MIT License](LICENSE).
