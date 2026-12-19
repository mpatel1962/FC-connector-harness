"""RWS connector against httpx.MockTransport simulators (no network).

One simulator serves RWS 1.0 (XHTML) and RWS 2.0 (HAL+JSON). Every fixture is synthetic.
"""

from __future__ import annotations

import base64
import json
import logging
import ssl
import threading
import time
import unittest
from unittest import mock
from xml.sax.saxutils import escape, quoteattr

from . import _support
from ._support import SENTINEL, capture_logs, check_records

from connector_harness import ConfigError, RwsSettings

HAVE_LIBS = _support.has_module("httpx") and _support.has_module("defusedxml")
if HAVE_LIBS:
    import httpx

    from connector_harness import rws

RWS_STATES = ("ok", "missing", "failed_read", "unsupported", "bad_quality")
HOST = "127.0.0.1"
FOREIGN = "192.0.2.99"  # TEST-NET-1

# name, type, lvalue, lstate, phstate
DEFAULT_SIGNALS = [
    ("diReady", "DI", "1", "not simulated", "valid"),
    ("doLamp", "DO", "0", "not simulated", "valid"),
    ("aiPressure", "AI", "2.5", "not simulated", "valid"),
    ("goCode", "GO", "7", "not simulated", "valid"),
    ("diEmpty", "DI", "", "not simulated", "valid"),
    ("xWeird", "XX", "1", "not simulated", "valid"),
    ("aiBad", "AI", "n/a", "not simulated", "valid"),
    ("diSim", "DI", "1", "simulated", "valid"),
    ("diInvalid", "DI", "1", "not simulated", "invalid"),
    ("diBoth", "DI", "1", "simulated", "invalid"),
]


def xml_doc(origin: str, items: list, next_href=None, next_raw=None) -> bytes:
    lis = []
    for item in items:
        inner = ""
        if "_self" in item:
            inner += f'<a href={quoteattr(item["_self"])} rel="self"/>'
        for key, value in item.items():
            if not key.startswith("_"):
                inner += f"<span class={quoteattr(key)}>{escape(value)}</span>"
        lis.append(f'<li class={quoteattr(item["_type"])} title={quoteattr(item.get("_title", ""))}>{inner}</li>')
    nxt = f'<a href={quoteattr(next_href)} rel="next"/>' if next_href else ""
    if next_raw is not None:
        nxt = next_raw  # raw markup for the next relation(s)
    return (
        '<?xml version="1.0" encoding="utf-8"?><html xmlns="http://www.w3.org/1999/xhtml"><head>'
        f'<base href={quoteattr(origin + "/rw/iosystem/")}/><title>rws</title></head><body>'
        f'<div class="state"><a href="signals" rel="self"/>{nxt}<ul>{"".join(lis)}</ul></div></body></html>'
    ).encode()


_ABSENT = object()


def hal_doc(origin: str, items: list, next_href=None, top_state=False, next_raw=_ABSENT) -> bytes:
    out = []
    for item in items:
        entry = {key: value for key, value in item.items() if key != "_self"}
        if "_self" in item:
            entry["_links"] = {"self": {"href": item["_self"]}}
        out.append(entry)
    links = {"base": {"href": origin + "/rw/iosystem/"}}
    if next_href:
        links["next"] = {"href": next_href}
    if next_raw is not _ABSENT:
        links.pop("next", None)
        key, value = next_raw  # (relation key, raw JSON value)
        links[key] = value
    body = {"_links": links, "state": out} if top_state else {"_links": links, "_embedded": {"resources": out}}
    return json.dumps(body).encode()


class FakeController:
    """A synthetic RWS controller for one protocol version. Records every request."""

    def __init__(self, version: str) -> None:
        self.version = version
        self.signals = [
            dict(name=n, type=t, lvalue=v, lstate=ls, phstate=ps, network="Local", device="Unit1")
            for n, t, v, ls, ps in DEFAULT_SIGNALS
        ]
        self.page_size = 4
        self.panel = {"ctrlstate": "motoron", "opmode": "AUTO", "speedratio": "80"}
        self.rapid = {"ctrlexecstate": "running", "cycle": "forever"}
        self.overrides: dict = {}  # path or path?query -> (status, body | Exception)
        self.next_override = None  # next href on the first list page
        self.next_raw = None  # first page: raw XHTML markup (1.0) or (key, JSON value) (2.0)
        self.self_override: dict = {}  # signal name -> self href
        self.resource_status: dict = {}  # signal name -> status for its own resource
        self.set_cookie = False
        self.require_auth = None  # "digest" | "basic"
        self.requests: list = []
        self.times: list = []
        self.challenged: list = []  # indexes of requests answered with an auth challenge
        self.active = 0
        self.max_active = 0
        self.delay = 0.0
        self._lock = threading.Lock()

    # -- rendering
    def _doc(self, origin, items, next_href=None, top_state=False, next_raw=None) -> bytes:
        if self.version == "1.0":
            return xml_doc(origin, items, next_href, next_raw)
        if next_raw is None:
            return hal_doc(origin, items, next_href, top_state)
        return hal_doc(origin, items, next_href, top_state, next_raw)

    def _content_type(self) -> str:
        return "application/xhtml+xml" if self.version == "1.0" else "application/hal+json;v=2.0"

    def _list_item(self, sig: dict) -> dict:
        path = f"signals/{sig['network']}/{sig['device']}/{sig['name']}"
        return {"_type": "ios-signal-li", "_title": f"{sig['network']}/{sig['device']}/{sig['name']}",
                "_self": self.self_override.get(sig["name"], path), "name": sig["name"], "type": sig["type"],
                "category": "", "lvalue": "0", "lstate": "not simulated"}

    def _resource(self, sig: dict) -> dict:
        item = {"_type": "ios-signal", "_title": f"{sig['network']}/{sig['device']}/{sig['name']}",
                "name": sig["name"], "type": sig["type"], "category": "", "lvalue": sig["lvalue"],
                "lstate": sig["lstate"], "phstate": sig["phstate"], "pvalue": sig["lvalue"], "quality": "1"}
        item["unitnm" if self.version == "1.0" else "devicenm"] = sig["device"]
        return item

    def _route(self, request):
        path = request.url.path
        # httpx drops a default port from the URL, as a controller's own base link may.
        port = f":{request.url.port}" if request.url.port else ""
        origin = f"{request.url.scheme}://{request.url.host}{port}"
        v1 = self.version == "1.0"
        if path == "/logout":
            return httpx.Response(200 if v1 else 204)
        if path == rws.PATH_SIGNALS:
            start = int(request.url.params.get("start", "0"))
            rows = self.signals[start:start + self.page_size]
            next_href = None
            if start + self.page_size < len(self.signals):
                next_href = f"signals?start={start + self.page_size}&limit={self.page_size}"
                if start == 0 and self.next_override is not None:
                    next_href = self.next_override
            next_raw = self.next_raw if start == 0 else None
            body = self._doc(origin, [self._list_item(s) for s in rows], next_href, next_raw=next_raw)
            return httpx.Response(200, content=body, headers={"Content-Type": self._content_type()})
        if path.startswith(rws.PATH_SIGNALS + "/"):
            network, device, name = (path[len(rws.PATH_SIGNALS) + 1:].split("/") + ["", "", ""])[:3]
            sig = next((s for s in self.signals if (s["network"], s["device"], s["name"]) == (network, device, name)),
                       None)
            missing_status = 400 if v1 else 404
            if sig is None:
                return httpx.Response(missing_status)
            if sig["name"] in self.resource_status:
                return httpx.Response(self.resource_status[sig["name"]])
            body = self._doc(origin, [self._resource(sig)], top_state=True)
            return httpx.Response(200, content=body, headers={"Content-Type": self._content_type()})
        panel = {
            rws.PATH_CTRLSTATE[self.version]: ("pnl-ctrlstate", {"ctrlstate": self.panel["ctrlstate"]}),
            rws.PATH_OPMODE: ("pnl-opmode", {"opmode": self.panel["opmode"]}),
            rws.PATH_SPEEDRATIO: ("pnl-speedratio", {"speedratio": self.panel["speedratio"]}),
            rws.PATH_EXECUTION: ("rap-execution", {"ctrlexecstate": self.rapid["ctrlexecstate"],
                                                   rws.CYCLE_FIELD[self.version]: self.rapid["cycle"]}),
        }
        if path in panel:
            item_type, fields = panel[path]
            items = [dict(_type=item_type, _title=item_type, **fields)]
            if path == rws.PATH_OPMODE and not v1:
                items.append({"_type": "pnl-lockstate-li", "_title": "lockstate", "lockstate": "unlocked"})
            body = self._doc(origin, items, top_state=not v1)
            return httpx.Response(200, content=body, headers={"Content-Type": self._content_type()})
        return httpx.Response(400 if v1 else 404)

    def handler(self, request):
        with self._lock:
            index = len(self.requests)
            self.requests.append(request)
            self.times.append(time.monotonic())
            self.active += 1
            self.max_active = max(self.max_active, self.active)
        try:
            if self.delay:
                time.sleep(self.delay)
            target = request.url.path + ("?" + request.url.query.decode() if request.url.query else "")
            override = self.overrides.get(target, self.overrides.get(request.url.path))
            if override is not None:
                status, body = override
                if isinstance(body, Exception):
                    raise body
                if status in (301, 302):
                    return httpx.Response(status, headers={"Location": f"https://{FOREIGN}/elsewhere"})
                if isinstance(body, (dict, list)):
                    body = json.dumps(body)
                return httpx.Response(status, content=body if isinstance(body, bytes) else str(body).encode())
            auth = request.headers.get("authorization", "")
            if self.require_auth == "digest" and not auth.startswith("Digest "):
                self.challenged.append(index)
                return httpx.Response(401, headers={
                    "WWW-Authenticate": 'Digest realm="validusers@robapi.abb", nonce="n0nce", qop="auth"'})
            if self.require_auth == "basic" and not auth.startswith("Basic "):
                return httpx.Response(401)
            if self.version == "2.0" and request.headers.get("accept") != "application/hal+json;v=2.0":
                return httpx.Response(406)
            response = self._route(request)
            if self.set_cookie and response.status_code < 300:
                response.headers["Set-Cookie"] = "-http-session-=s1; path=/"
            return response
        finally:
            with self._lock:
                self.active -= 1

    def transport(self):
        return httpx.MockTransport(self.handler)

    def targets(self) -> list:
        return [r.url.path + ("?" + r.url.query.decode() if r.url.query else "") for r in self.requests]


class _RwsBase:
    """Tests that run against both protocol versions."""

    VERSION = "2.0"

    def setUp(self):
        self.ctrl = FakeController(self.VERSION)
        self.call_starts = set()  # request indexes where a read call began
        # The connector builds httpx.HTTPTransport(...) and wraps it; the test replaces the
        # inner transport with a MockTransport and records how it was built.
        self.transport_kwargs = []

        def fake_transport(**kwargs):
            self.transport_kwargs.append(kwargs)
            return self.ctrl.transport()

        patcher = mock.patch.object(httpx, "HTTPTransport", side_effect=fake_transport)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.assert_read_only_traffic)  # runtime spy on every test

    def cfg(self, **kw) -> "RwsSettings":
        base = dict(host=HOST, rws_version=self.VERSION, poll_interval=0.1, allow_fast_poll=True)
        if self.VERSION == "1.0":
            base["allow_insecure"] = True
        base.update(kw)
        return RwsSettings(**base)

    def assert_read_only_traffic(self):
        for request, target in zip(self.ctrl.requests, self.ctrl.targets()):
            self.assertEqual(request.method, "GET")
            self.assertTrue(rws.allowed_target(self.VERSION, target) or target == "/logout", target)
            self.assertEqual(request.url.host, HOST)
            accept = request.headers.get("accept", "")
            if self.VERSION == "2.0":
                self.assertEqual(accept, "application/hal+json;v=2.0")
            else:
                self.assertNotIn("hal+json", accept)
        # Sequential calls: at most one logout per call, always last. Pacing includes
        # the gap across calls, Digest retries and logout.
        if self.call_starts is None:
            return
        boundaries = sorted(self.call_starts | {0, len(self.ctrl.requests)})
        for start, end in zip(boundaries, boundaries[1:]):
            requests = self.ctrl.requests[start:end]
            logouts = [r for r in requests if r.url.path == "/logout"]
            self.assertLessEqual(len(logouts), 1)
            if logouts:
                self.assertIs(requests[-1], logouts[-1])
        for index in range(1, len(self.ctrl.times)):
            self.assertGreaterEqual(self.ctrl.times[index] - self.ctrl.times[index - 1], 0.045)

    def read(self, addresses, **kw):
        settings = self.cfg(**kw)
        if self.call_starts is not None:
            self.call_starts.add(len(self.ctrl.times))
        return rws.read(settings, addresses)

    # -- grammar and values

    def raw_doc(self, item_type, pairs, href=None):
        """Render duplicate fields without a dict discarding them."""
        if self.VERSION == "1.0":
            fields = ''.join(f'<span class={quoteattr(k)}>{escape(v)}</span>' for k, v in pairs)
            link = f'<a rel="self" href={quoteattr(href)}/>' if href else ''
            return f'<html><body><ul><li class="{item_type}">{fields}{link}</li></ul></body></html>'.encode()
        fields = [("_type", item_type), *pairs]
        if href:
            fields.append(("_links", {"self": {"href": href}}))
        raw = ','.join(json.dumps(k) + ':' + json.dumps(v) for k, v in fields)
        return ('{"state":[{' + raw + '}]}').encode()

    def test_ce130_r2_scalar_repeats_fail_only_their_address(self):
        cases = [
            (rws.PATH_SPEEDRATIO, "pnl-speedratio", "speedratio", "10", "90", "panel:speedratio"),
            (rws.PATH_EXECUTION, "rap-execution", rws.CYCLE_FIELD[self.VERSION], "forever", "once", "rapid:cycle"),
        ]
        for path, item_type, field, first, other, address in cases:
            for second in (first, other):
                with self.subTest(field=field, second=second):
                    pairs = [(field, first), (field, second), ("ctrlexecstate", "running")]
                    self.ctrl.overrides[path] = (200, self.raw_doc(item_type, pairs))
                    records = self.read([address, "rapid:execstate"])
                    self.assertEqual((records[0].state, records[0].value, records[0].error),
                                     ("failed_read", None, "malformed reply"))
                    self.assertEqual((records[1].state, records[1].value), ("ok", "running"))

    def test_ce130_r2_signal_resource_repeats(self):
        fields = dict(name="diReady", type="DI", lvalue="1", lstate="not simulated", phstate="valid")
        path = rws.PATH_SIGNALS + "/Local/Unit1/diReady"
        for field, value in fields.items():
            for second in (value, "different"):
                with self.subTest(field=field, second=second):
                    pairs = [*fields.items(), (field, second)]
                    self.ctrl.overrides[path] = (200, self.raw_doc("ios-signal", pairs))
                    records = self.read(["signal:diReady", "signal:doLamp"])
                    self.assertEqual((records[0].state, records[0].error), ("failed_read", "malformed reply"))
                    self.assertIsNone(records[0].value)
                    self.assertEqual(records[1].state, "ok")

    def test_ce130_r2_list_repeats_have_local_scope(self):
        path = rws.PATH_SIGNALS + "/Local/Unit1/diReady"
        for field in ("name", "type", "lvalue"):
            with self.subTest(field=field):
                pairs = [("name", "diReady"), ("type", "DI"), (field, "other"), (field, "third")]
                self.ctrl.overrides[rws.PATH_SIGNALS] = (200, self.raw_doc("ios-signal-li", pairs, path))
                records = self.read(["signal:diReady", "signal:other", "signal:third", "signal:absent"])
                expected = [("failed_read", "malformed reply")] * 4 if field == "name" else [
                    ("failed_read", "malformed reply") if field == "type" else ("ok", None),
                    ("missing", "signal name not found"), ("missing", "signal name not found"),
                    ("missing", "signal name not found"),
                ]
                self.assertEqual([(r.state, r.error) for r in records], expected)

    def test_ce130_r3_signal_fields_are_resource_only(self):
        fields = dict(name="diReady", type="DI", lvalue="1", lstate="not simulated", phstate="valid")
        cases = [
            ({"lvalue": _ABSENT}, ("failed_read", None, "malformed reply", None)),
            ({"lstate": _ABSENT}, ("failed_read", None, "signal state not reported", None)),
            ({"phstate": _ABSENT}, ("ok", True, None, "phstate=absent")),
            ({"type": _ABSENT}, ("ok", True, None, None)),
            ({"type": "DO"}, ("failed_read", None, "malformed reply", None)),
            ({"lstate": "simulated", "lvalue": _ABSENT}, ("failed_read", None, "malformed reply", None)),
            ({"lstate": "simulated", "phstate": _ABSENT},
             ("bad_quality", None, "signal is simulated", "lstate=simulated")),
        ]
        for changes, expected in cases:
            for nulls in ((False, True) if self.VERSION == "2.0" else (False,)):
                with self.subTest(changes=changes, nulls=nulls):
                    item = dict(fields)
                    item.update(changes)
                    pairs = [(k, None if v is _ABSENT else v) for k, v in item.items()
                             if v is not _ABSENT or nulls]
                    self.ctrl.overrides[rws.PATH_SIGNALS + "/Local/Unit1/diReady"] = (
                        200, self.raw_doc("ios-signal", pairs))
                    record = self.read(["signal:diReady"])[0]
                    self.assertEqual((record.state, record.value, record.error, record.quality_raw), expected)

    def test_ce130_r4_spacing_survives_logout_and_next_call(self):
        kw = dict(username="operator", password="synthetic-session")
        self.read(["panel:opmode", "panel:ctrlstate", "panel:speedratio"], **kw)
        boundary = len(self.ctrl.times)
        self.read(["panel:opmode"], **kw)
        self.assertEqual(self.ctrl.targets()[boundary - 1], "/logout")
        self.assertGreaterEqual(self.ctrl.times[boundary] - self.ctrl.times[boundary - 1], 0.045)

    def test_ce130_r2_nested_and_out_of_scope_fields_do_not_repeat(self):
        if self.VERSION == "1.0":
            body = (b'<li class="pnl-speedratio"><span class="speedratio">10</span>'
                    b'<div><span class="speedratio">90</span></div>'
                    b'<span class="unused">one</span><span class="unused">two</span></li>')
        else:
            body = (b'{"state":[{"_type":"pnl-speedratio","speedratio":"10",'
                    b'"nested":{"speedratio":"90","speedratio":"80"},"unused":1,"unused":2}]}')
        self.ctrl.overrides[rws.PATH_SPEEDRATIO] = (200, body)
        record = self.read(["panel:speedratio"])[0]
        self.assertEqual((record.state, record.value), ("ok", 10))

    def test_ce130_r2_bad_list_name_keeps_other_rows_and_cap_reason(self):
        bad = self.raw_doc("ios-signal-li", [("name", "first"), ("name", "second"), ("type", "DI")],
                           rws.PATH_SIGNALS + "/Local/Unit1/first")
        good = self.ctrl._doc(self.cfg().base_url, [self.ctrl._list_item(self.ctrl.signals[0])])
        if self.VERSION == "1.0":
            bad_item = bad[bad.index(b'<li '):bad.index(b'</li>') + 5]
            good = good.replace(b'<ul>', b'<ul>' + bad_item)
            capped = good.replace(b'</body>', b'<a rel="next" href="/rw/iosystem/signals?start=1"/></body>')
        else:
            bad_item = bad[len(b'{"state":['):-2]
            good = good.replace(b'"resources": [', b'"resources": [' + bad_item + b',')
            capped = good.replace(b'"_links": {', b'"_links": {"next":{"href":"/rw/iosystem/signals?start=1"},', 1)
        for cap, body in ((False, good), (True, capped)):
            with self.subTest(cap=cap):
                self.ctrl.overrides[rws.PATH_SIGNALS] = (200, body)
                records = self.read(["signal:first", "signal:second", "signal:absent", "signal:diReady"])
                self.assertEqual([r.error for r in records[:3]], ["malformed reply", "malformed reply",
                                 "signal list truncated" if cap else "malformed reply"])
                # Repeated identical pages make the clean name ambiguous at the cap.
                self.assertEqual(records[3].state, "failed_read" if cap else "ok")

    def test_ce130_r3_presence_and_type_precedence(self):
        path = rws.PATH_SIGNALS + "/Local/Unit1/diReady"
        for resource_type, list_type, expected in (
            ("XX", "DI", "malformed reply"), ("XX", "XX", "signal type is not supported"),
            ("DI", "DI", "malformed reply"),
        ):
            with self.subTest(resource_type=resource_type, list_type=list_type):
                self.ctrl.signals[0]["type"] = list_type
                self.ctrl.overrides[path] = (200, self.raw_doc("ios-signal", [("name", "diReady"),
                                            ("type", resource_type), ("lstate", "simulated")]))
                record = self.read(["signal:diReady"])[0]
                self.assertEqual(record.error, expected)

    def test_ce130_r4_different_targets_have_independent_pacing(self):
        # A deterministic clock checks the exact minimum without scheduler tolerance.
        from connector_harness import _target

        now = [100.0]
        sleeps = []

        def sleep(seconds):
            sleeps.append(seconds)
            now[0] += seconds

        def handler(request):
            return self.ctrl._route(request)

        with mock.patch.object(time, "monotonic", side_effect=lambda: now[0]), \
                mock.patch.object(time, "sleep", side_effect=sleep), \
                mock.patch.object(_target, "_last_start", {}), \
                mock.patch.object(rws, "_PACERS", {}), \
                mock.patch.object(httpx, "HTTPTransport", side_effect=lambda **kw: httpx.MockTransport(handler)):
            rws.read(self.cfg(), ["panel:opmode", "panel:ctrlstate", "panel:speedratio"])
            before = list(sleeps)
            rws.read(self.cfg(host="192.0.2.10"), ["panel:opmode"])
            self.assertEqual(sleeps, before)
            rws.read(self.cfg(), ["panel:opmode"])
            self.assertAlmostEqual(now[0], 100.15)
            self.assertAlmostEqual(sleeps[-1], 0.05)

    def test_grammar(self):
        accepted = ["signal:diReady", "signal:A_1", "signal:" + "x" * 64, "panel:ctrlstate", "panel:opmode",
                    "panel:speedratio", "rapid:execstate", "rapid:cycle"]
        rejected = ["signal:", "signal:" + "x" * 65, "signal:a-b", "signal:a b", "Signal:x", "panel:CtrlState",
                    "panel:ctrl-state", "panel:other", "rapid:tasks", "elog:0", "/rw/panel/opmode", "",
                    "signal:x;y"]
        for text in accepted:
            self.assertIsNotNone(rws.parse_address(text), text)
        for text in rejected:
            self.assertIsNone(rws.parse_address(text), text)

    def test_ok_values_and_paths(self):
        addresses = ["panel:ctrlstate", "panel:opmode", "panel:speedratio", "rapid:execstate", "rapid:cycle",
                     "signal:diReady", "signal:doLamp", "signal:aiPressure", "signal:goCode"]
        records = self.read(addresses, max_age=0.0001)
        check_records(self, records, addresses, "unknown", ("ok",))
        self.assertEqual([r.value for r in records],
                         ["motoron", "AUTO", 80, "running", "forever", True, False, 2.5, 7])
        self.assertEqual([r.value_type for r in records],
                         ["str", "str", "int", "str", "str", "bool", "bool", "float", "int"])
        scheme = "http" if self.VERSION == "1.0" else "https"
        port = 80 if self.VERSION == "1.0" else 443
        for record in records:
            self.assertIsNone(record.quality_raw)
            self.assertIsNone(record.source_timestamp)
            self.assertEqual(record.source_id, f"rws{self.VERSION.replace('.', '')}+{scheme}://{HOST}:{port}")
        targets = self.ctrl.targets()
        self.assertIn(rws.PATH_CTRLSTATE[self.VERSION], targets)
        self.assertEqual(targets.count(rws.PATH_EXECUTION), 1)
        # One single-resource GET per requested signal, after the list.
        singles = [t for t in targets if t.startswith(rws.PATH_SIGNALS + "/")]
        self.assertEqual(singles, [f"{rws.PATH_SIGNALS}/Local/Unit1/{n}"
                                   for n in ("diReady", "doLamp", "aiPressure", "goCode")])
        self.assertEqual(self.ctrl.requests[0].url.scheme, scheme)

    def test_list_is_paged_by_next_links_only(self):
        self.ctrl.page_size = 3
        records = self.read(["signal:diBoth", "signal:nope"])
        self.assertEqual([(r.state, r.error) for r in records],
                         [("bad_quality", "signal is simulated"), ("missing", "signal name not found")])
        pages = [t for t in self.ctrl.targets() if t.partition("?")[0] == rws.PATH_SIGNALS]
        self.assertEqual(pages, [rws.PATH_SIGNALS, f"{rws.PATH_SIGNALS}?start=3&limit=3",
                                 f"{rws.PATH_SIGNALS}?start=6&limit=3", f"{rws.PATH_SIGNALS}?start=9&limit=3"])

    def test_states(self):
        self.ctrl.panel["speedratio"] = "150"
        self.ctrl.overrides[rws.PATH_EXECUTION] = (500, b"")
        addresses = ["signal:nope", "signal:xWeird", "elog:1", "signal:diEmpty", "panel:speedratio",
                     "rapid:cycle", "signal:aiBad", "signal:diSim"]
        records = self.read(addresses)
        check_records(self, records, addresses, "unknown", RWS_STATES)
        self.assertEqual(
            [(r.state, r.error) for r in records],
            [("missing", "signal name not found"), ("unsupported", "signal type is not supported"),
             ("unsupported", "address is outside the grammar"),
             ("failed_read", "unusable bool: signal value is not 0 or 1"), ("failed_read", "unusable speed ratio"),
             ("failed_read", "http status 500"), ("failed_read", "unusable analog value"),
             ("bad_quality", "signal is simulated")],
        )

    def test_simulated_and_invalid_signals_are_bad_quality(self):
        records = self.read(["signal:diSim", "signal:diInvalid", "signal:diBoth", "signal:diReady"])
        self.assertEqual([(r.state, r.value, r.value_type, r.quality_raw) for r in records], [
            ("bad_quality", None, "null", "lstate=simulated"),
            ("bad_quality", None, "null", "phstate=invalid"),
            ("bad_quality", None, "null", "lstate=simulated"),  # lstate wins
            ("ok", True, "bool", None),
        ])

    def test_value_comes_from_the_signal_resource_not_the_list(self):
        # The list rows carry lvalue "0"; the resources carry the real values.
        records = self.read(["signal:diReady"])
        self.assertIs(records[0].value, True)

    def test_empty_digital_value_is_null_not_zero(self):
        records = self.read(["signal:diEmpty"])
        self.assertIsNone(records[0].value)
        self.assertIsNot(records[0].value, False)
        self.assertNotEqual(records[0].value, 0)
        self.assertEqual(records[0].value_type, "null")

    def test_never_stale(self):
        records = self.read(["signal:diReady", "panel:ctrlstate"], max_age=0.000001)
        self.assertEqual([r.state for r in records], ["ok", "ok"])

    def test_documented_value_sets(self):
        for value in rws.CTRLSTATE_VALUES:
            self.ctrl.panel["ctrlstate"] = value
            self.assertEqual(self.read(["panel:ctrlstate"])[0].value, value)
        for value in rws.OPMODE_VALUES:
            self.ctrl.panel["opmode"] = value
            self.assertEqual(self.read(["panel:opmode"])[0].value, value)

    def test_undocumented_words_pass_and_other_text_fails(self):
        self.ctrl.panel["ctrlstate"] = "new_STATE"
        self.ctrl.rapid["ctrlexecstate"] = "paused_x"
        records = self.read(["panel:ctrlstate", "rapid:execstate"])
        self.assertEqual([(r.state, r.value) for r in records], [("ok", "new_STATE"), ("ok", "paused_x")])
        for bad in ("motor on", "x1", "", "a" * 33, "ü", "run-ning"):
            with self.subTest(value=bad):
                self.ctrl.panel["opmode"] = bad
                self.ctrl.rapid["cycle"] = bad
                records = self.read(["panel:opmode", "rapid:cycle"])
                self.assertEqual([(r.state, r.error) for r in records],
                                 [("failed_read", "unusable state value")] * 2)

    def test_speed_ratio_is_ascii_digits_0_to_100(self):
        for text, expected in (("0", 0), ("100", 100), ("42", 42)):
            self.ctrl.panel["speedratio"] = text
            self.assertEqual(self.read(["panel:speedratio"])[0].value, expected)
        for text in ("²", "٣", "1²", " 80x", "-5", "101", "1000", "", "8.5", " 75", "75 ", " 42 ", "\t9", "9\n"):
            with self.subTest(text=repr(text)):
                self.ctrl.panel["speedratio"] = text
                records = self.read(["panel:speedratio"])
                self.assertEqual((records[0].state, records[0].error), ("failed_read", "unusable speed ratio"))

    def test_fields_are_matched_raw(self):
        """No field is stripped or case-folded before its value rule."""
        for value in (" motoron", "motoron ", "\tmotoron"):
            with self.subTest(ctrlstate=repr(value)):
                self.ctrl.panel["ctrlstate"] = value
                record = self.read(["panel:ctrlstate"])[0]
                self.assertEqual((record.state, record.error, record.value),
                                 ("failed_read", "unusable state value", None))
        self.ctrl.rapid["ctrlexecstate"] = "running "
        self.assertEqual(self.read(["rapid:execstate"])[0].error, "unusable state value")
        cases = [
            ("lvalue", " 1", "DI", ("failed_read", "unusable bool: signal value is not 0 or 1")),
            ("lvalue", "1 ", "DO", ("failed_read", "unusable bool: signal value is not 0 or 1")),
            ("lvalue", " 2.5", "AI", ("failed_read", "unusable analog value")),
            ("lvalue", "7 ", "GO", ("failed_read", "unusable group value")),
            ("type", " DI", None, ("unsupported", "signal type is not supported")),
            ("type", "di", None, ("unsupported", "signal type is not supported")),
            ("lstate", " simulated", "DI", ("failed_read", "unusable signal state")),
            ("lstate", "Simulated", "DI", ("failed_read", "unusable signal state")),
            ("lstate", "not simulated ", "DI", ("failed_read", "unusable signal state")),
            ("phstate", "Invalid", "DI", ("failed_read", "unusable signal state")),
            ("phstate", " valid", "DI", ("failed_read", "unusable signal state")),
        ]
        for field, value, signal_type, expected in cases:
            with self.subTest(field=field, value=repr(value)):
                self.ctrl = FakeController(self.VERSION)
                self.call_starts = set()
                signal = self.ctrl.signals[0]  # diReady, DI, "1"
                if signal_type is not None:
                    signal["type"] = signal_type
                signal[field] = value
                record = self.read(["signal:diReady"])[0]
                self.assertEqual((record.state, record.error), expected)
                self.assertIsNone(record.value)

    def test_signal_name_is_matched_raw(self):
        self.ctrl.signals[0]["name"] = "diReady "
        record = self.read(["signal:diReady"])[0]
        self.assertEqual((record.state, record.error), ("missing", "signal name not found"))

    # -- paging and links

    def test_twenty_page_cap(self):
        self.ctrl.signals = [dict(name=f"s{i}", type="DI", lvalue="1", lstate="not simulated", phstate="valid",
                                  network="Local", device="Unit1") for i in range(25)]
        self.ctrl.page_size = 1
        records = self.read(["signal:absent", "signal:s19", "signal:s20"])
        self.assertEqual([(r.state, r.error) for r in records],
                         [("failed_read", "signal list truncated"), ("ok", None),
                          ("failed_read", "signal list truncated")])
        pages = [t for t in self.ctrl.targets() if t.partition("?")[0] == rws.PATH_SIGNALS]
        self.assertEqual(len(pages), rws.MAX_PAGES)

    def test_foreign_or_off_path_next_link_is_refused(self):
        for href in (f"http://{FOREIGN}/rw/iosystem/signals?start=4", f"https://{FOREIGN}/rw/iosystem/signals",
                     "//" + FOREIGN + "/rw/iosystem/signals", f"{'https' if self.VERSION == '2.0' else 'http'}://"
                     f"{HOST}:8080/rw/iosystem/signals?start=4", "/rw/panel/opmode", "../rapid/execution",
                     "signals/../../users", f"http://user:pw@{HOST}/rw/iosystem/signals"):
            with self.subTest(href=href):
                self.ctrl.requests.clear()
                self.ctrl.times.clear()
                self.call_starts.clear()
                self.ctrl.next_override = href
                records = self.read(["signal:diReady", "signal:diSim", "panel:opmode"])
                self.assertEqual([(r.state, r.error) for r in records],
                                 [("failed_read", "signal list link refused")] * 2 + [("ok", None)])
                self.assertEqual([t for t in self.ctrl.targets() if t.startswith(rws.PATH_SIGNALS)],
                                 [rws.PATH_SIGNALS])

    def test_same_origin_with_default_port_omitted_is_followed(self):
        scheme = "http" if self.VERSION == "1.0" else "https"
        self.ctrl.next_override = f"{scheme}://{HOST}/rw/iosystem/signals?start=4&limit=4"
        records = self.read(["signal:diBoth"])
        self.assertEqual(records[0].quality_raw, "lstate=simulated")

    GOOD_NEXT = "signals?start=4&limit=4"
    OTHER_NEXT = "signals?start=8&limit=4"

    def next_cases(self):
        """(raw next markup or HAL (key, value), followed?) per version."""
        good, other = self.GOOD_NEXT, self.OTHER_NEXT
        if self.VERSION == "1.0":
            g, o = quoteattr(good), quoteattr(other)
            return [
                (f'<link rel="next" href={g}/>', True),
                (f'<a rel="NEXT" href={g}/>', True),
                (f'<a rel="prev Next" href={g}/>', True),
                (f'<a rel="next" href={g}/><link rel="next" href={g}/>', True),
                ('<a rel="next"/>', False),
                ('<link rel="next" href=""/>', False),
                (f'<a rel="next" href={g}/><link rel="next" href={o}/>', False),
                (f'<a rel="next" href={g}/><a rel="Next" href={quoteattr("http://" + FOREIGN + "/rw/iosystem/signals")}/>',
                 False),
                (f'<link rel="NEXT" href={quoteattr("/rw/panel/opmode")}/>', False),
            ]
        return [
            (("next", [{"href": good}]), True),
            (("Next", {"href": good}), True),
            (("next", [{"href": good}, {"href": good}]), True),
            (("next", {}), False),
            (("next", {"href": 5}), False),
            (("next", None), False),
            (("next", []), False),
            (("next", good), False),
            (("next", [{"href": good}, {"href": other}]), False),
            (("next", [{"href": good}, "x"]), False),
            (("NEXT", {"href": f"https://{FOREIGN}/rw/iosystem/signals"}), False),
        ]

    def test_every_next_relation_counts(self):
        for raw, followed in self.next_cases():
            with self.subTest(raw=raw):
                self.ctrl.requests.clear()
                self.ctrl.times.clear()
                self.call_starts.clear()
                self.ctrl.next_raw = raw
                records = self.read(["signal:diSim", "signal:nope", "panel:opmode"])
                pages = [t for t in self.ctrl.targets() if t.partition("?")[0] == rws.PATH_SIGNALS]
                if followed:
                    self.assertEqual([(r.state, r.error) for r in records],
                                     [("bad_quality", "signal is simulated"), ("missing", "signal name not found"),
                                      ("ok", None)])
                    self.assertEqual(pages[:2], [rws.PATH_SIGNALS, f"{rws.PATH_SIGNALS}?start=4&limit=4"])
                else:
                    self.assertEqual([(r.state, r.error) for r in records],
                                     [("failed_read", "signal list link refused")] * 2 + [("ok", None)])
                    self.assertEqual(pages, [rws.PATH_SIGNALS])

    def test_refused_next_link_fails_names_seen_on_earlier_pages(self):
        self.ctrl.page_size = 2
        # Page 1 (diReady, doLamp) links to page 2, whose next link goes to a foreign host.
        original = self.ctrl._route

        def route(request):
            response = original(request)
            if request.url.params.get("start") == "2":
                body = response.content.replace(b"signals?start=4&amp;limit=2", f"http://{FOREIGN}/x".encode())
                body = body.replace(b"signals?start=4&limit=2", f"https://{FOREIGN}/x".encode())
                return httpx.Response(200, content=body, headers={"Content-Type": response.headers["content-type"]})
            return response

        self.ctrl._route = route
        records = self.read(["signal:diReady", "panel:ctrlstate"])
        self.assertEqual([(r.state, r.error) for r in records],
                         [("failed_read", "signal list link refused"), ("ok", None)])

    def test_foreign_or_off_path_self_link_is_refused(self):
        for href in (f"http://{FOREIGN}/rw/iosystem/signals/Local/Unit1/diReady", "/rw/panel/opmode",
                     "signals/Local/Unit1/other", "signals/Local/../../../users/diReady",
                     "signals/Local/Unit1/diReady?x=1", "signals/Local/Unit1/diReady;state",
                     "signals/a/b/c/diReady"):
            with self.subTest(href=href):
                self.ctrl.requests.clear()
                self.ctrl.times.clear()
                self.call_starts.clear()
                self.ctrl.self_override = {"diReady": href}
                records = self.read(["signal:diReady"])
                self.assertEqual((records[0].state, records[0].error), ("failed_read", "signal link refused"))
                self.assertFalse([t for t in self.ctrl.targets() if t.startswith(rws.PATH_SIGNALS + "/")])

    def test_one_resource_request_per_signal(self):
        self.read(["signal:diReady", "signal:diReady", "signal:diSim"])
        singles = [t for t in self.ctrl.targets() if t.startswith(rws.PATH_SIGNALS + "/")]
        self.assertEqual(len(singles), 2)

    def test_ambiguous_signal_name(self):
        self.ctrl.signals.append(dict(name="diReady", type="DI", lvalue="0", lstate="not simulated",
                                      phstate="valid", network="Local", device="Unit2"))
        records = self.read(["signal:diReady"])
        self.assertEqual((records[0].state, records[0].error), ("failed_read", "signal name is ambiguous"))

    # -- status codes

    def test_single_resource_not_found_is_missing(self):
        self.ctrl.resource_status["diReady"] = 400 if self.VERSION == "1.0" else 404
        records = self.read(["signal:diReady"])
        self.assertEqual((records[0].state, records[0].error), ("missing", "signal not found"))

    def test_other_version_not_found_code_on_a_resource_is_failed_read(self):
        status = 404 if self.VERSION == "1.0" else 400
        self.ctrl.resource_status["diReady"] = status
        records = self.read(["signal:diReady"])
        self.assertEqual((records[0].state, records[0].error), ("failed_read", f"http status {status}"))

    def test_not_found_codes_on_list_and_panel_are_failed_read(self):
        status = 400 if self.VERSION == "1.0" else 404
        for path in (rws.PATH_SIGNALS, rws.PATH_CTRLSTATE[self.VERSION], rws.PATH_EXECUTION):
            with self.subTest(path=path):
                self.ctrl.overrides = {path: (status, b"")}
                records = self.read(["signal:diReady", "panel:ctrlstate", "rapid:cycle"])
                states = {r.address: (r.state, r.error) for r in records}
                self.assertIn(("failed_read", f"http status {status}"), states.values())
                self.assertNotIn("missing", [r.state for r in records])

    def test_401_stops_the_call(self):
        self.ctrl.set_cookie = True
        self.ctrl.overrides[rws.PATH_OPMODE] = (401, b"")
        records = self.read(["panel:ctrlstate", "panel:opmode", "panel:speedratio", "signal:diReady", "bad"],
                            username="operator", password="pw-test-9")
        self.assertEqual([(r.state, r.error) for r in records],
                         [("ok", None), ("failed_read", "not authorised"), ("failed_read", "not authorised"),
                          ("failed_read", "not authorised"), ("unsupported", "address is outside the grammar")])
        # No request after the 401, and no logout.
        self.assertEqual(self.ctrl.targets(), [rws.PATH_CTRLSTATE[self.VERSION], rws.PATH_OPMODE])

    def test_first_503_stops_the_call(self):
        self.ctrl.overrides[rws.PATH_OPMODE] = (503, b"")
        records = self.read(["panel:opmode", "panel:ctrlstate", "signal:diReady"], username="op", password="pw-t-5")
        self.assertEqual([(r.state, r.error) for r in records],
                         [("failed_read", "controller busy or session limit reached")] * 3)
        # No further request, no logout.
        self.assertEqual(self.ctrl.targets(), [rws.PATH_OPMODE])

    def test_503_cookie_is_judged_before_the_reply(self):
        """A 503 reply that itself sets a session cookie is still 'busy' (no cookie before it)."""
        original = self.ctrl.handler

        def handler(request):
            if request.url.path == rws.PATH_OPMODE:
                self.ctrl.requests.append(request)
                self.ctrl.times.append(time.monotonic())
                return httpx.Response(503, headers={"Set-Cookie": "-http-session-=late; path=/"})
            return original(request)

        self.ctrl.handler = handler
        records = self.read(["panel:opmode", "panel:ctrlstate"], username="operator", password="pw-test-10")
        self.assertEqual([(r.state, r.error) for r in records],
                         [("failed_read", "controller busy or session limit reached")] * 2)
        self.assertEqual(self.ctrl.targets(), [rws.PATH_OPMODE])

    def test_non_200_replies_are_closed_before_the_next_request(self):
        events = []

        class Tracked(httpx.SyncByteStream):
            def __iter__(self):
                yield b"busy"

            def close(self):
                events.append("closed")

        original = self.ctrl.handler

        def handler(request):
            events.append(("request", request.url.path))
            if request.url.path == rws.PATH_OPMODE:
                self.ctrl.requests.append(request)
                self.ctrl.times.append(time.monotonic())
                return httpx.Response(500, stream=Tracked())
            return original(request)

        self.ctrl.handler = handler
        records = self.read(["panel:opmode", "panel:ctrlstate"])
        self.assertEqual([(r.state, r.error) for r in records], [("failed_read", "http status 500"), ("ok", None)])
        first = events.index(("request", rws.PATH_OPMODE))
        following = events.index(("request", rws.PATH_CTRLSTATE[self.VERSION]))
        self.assertIn("closed", events[first:following])

    def test_redirect_is_not_followed(self):
        self.ctrl.overrides[rws.PATH_CTRLSTATE[self.VERSION]] = (302, b"")
        records = self.read(["panel:ctrlstate"])
        self.assertEqual((records[0].state, records[0].error), ("failed_read", "http status 302"))
        self.assertEqual(self.ctrl.targets(), [rws.PATH_CTRLSTATE[self.VERSION]])

    # -- transport

    def test_timeout_marks_later_reads_unusable(self):
        self.ctrl.overrides[rws.PATH_CTRLSTATE[self.VERSION]] = (200, httpx.ReadTimeout("stalled"))
        records = self.read(["panel:ctrlstate", "panel:opmode", "bad"])
        self.assertEqual([(r.state, r.error) for r in records],
                         [("failed_read", "timeout"), ("failed_read", "connection unusable"),
                          ("unsupported", "address is outside the grammar")])

    def test_transport_error(self):
        self.ctrl.overrides[rws.PATH_SIGNALS] = (200, httpx.ConnectError("refused"))
        records = self.read(["signal:diReady"])
        self.assertEqual((records[0].state, records[0].error), ("failed_read", "connection failed"))

    def test_malformed_body_breaks_later_addresses(self):
        self.ctrl.overrides[rws.PATH_OPMODE] = (200, b"not json and not xml <<<")
        records = self.read(["panel:opmode", "panel:ctrlstate", "signal:diReady"])
        self.assertEqual([(r.state, r.error) for r in records],
                         [("failed_read", "malformed reply"), ("failed_read", "connection unusable"),
                          ("failed_read", "connection unusable")])

    def test_unexpected_error_is_malformed_reply_and_breaks_the_call(self):
        with mock.patch.object(rws, "_signal_value", side_effect=RuntimeError("boom")):
            records = self.read(["signal:diReady", "panel:opmode", "bad"])
        self.assertEqual([(r.state, r.error) for r in records],
                         [("failed_read", "malformed reply"), ("failed_read", "connection unusable"),
                          ("unsupported", "address is outside the grammar")])
        self.assertNotIn(rws.PATH_OPMODE, self.ctrl.targets())

    def test_shape_mismatch_fails_only_that_address(self):
        """A parsed document without exactly one expected item or field fails only its address."""
        origin = f"http://{HOST}"
        v2 = self.VERSION == "2.0"
        no_item = self.ctrl._doc(origin, [{"_type": "other-li", "_title": "x", "x": "1"}], top_state=v2)
        no_field = self.ctrl._doc(origin, [{"_type": "pnl-opmode", "_title": "o", "other": "AUTO"}], top_state=v2)
        two_items = self.ctrl._doc(origin, [{"_type": "pnl-opmode", "_title": "o", "opmode": "AUTO"}] * 2,
                                   top_state=v2)
        for body in (no_item, no_field, two_items):
            with self.subTest(body=body[:80]):
                self.ctrl = FakeController(self.VERSION)
                self.call_starts = set()
                self.ctrl.overrides[rws.PATH_OPMODE] = (200, body)
                records = self.read(["panel:opmode", "panel:ctrlstate", "signal:diReady"])
                self.assertEqual([(r.state, r.error, r.value) for r in records],
                                 [("failed_read", "malformed reply", None), ("ok", None, "motoron"),
                                  ("ok", None, True)])
        # A signal resource that parses but holds no signal item fails only that signal.
        self.ctrl = FakeController(self.VERSION)
        self.call_starts = set()
        self.ctrl.overrides[f"{rws.PATH_SIGNALS}/Local/Unit1/diReady"] = (
            200, self.ctrl._doc(origin, [{"_type": "other-li", "_title": "x", "x": "1"}], top_state=v2))
        records = self.read(["signal:diReady", "signal:doLamp", "panel:opmode"])
        self.assertEqual([(r.state, r.error, r.value) for r in records],
                         [("failed_read", "malformed reply", None), ("ok", None, False), ("ok", None, "AUTO")])

    def test_non_finite_analog_value_is_failed_read(self):
        for text in ("1e309", "-1e309", "+1E400", "inf", "nan", "-inf"):
            with self.subTest(text=text):
                self.ctrl = FakeController(self.VERSION)
                self.call_starts = set()
                self.ctrl.signals[2]["lvalue"] = text  # aiPressure, AI
                record = self.read(["signal:aiPressure"])[0]
                self.assertEqual((record.state, record.error, record.value),
                                 ("failed_read", "unusable analog value", None))
        for text, expected in (("1e3", 1000.0), ("-1.5E-2", -0.015), ("1.7e308", 1.7e308)):
            with self.subTest(text=text):
                self.ctrl = FakeController(self.VERSION)
                self.call_starts = set()
                self.ctrl.signals[2]["lvalue"] = text
                record = self.read(["signal:aiPressure"])[0]
                self.assertEqual((record.state, record.value), ("ok", expected))

    def test_body_limit_at_the_body_read_keeps_its_reason(self):
        """A size or deadline limit hit while the 200 body is read, after get() returned."""
        from defusedxml import ElementTree

        for reason in ("reply too large", "timeout", "compressed reply refused"):
            with self.subTest(reason=reason):
                closed = []

                class LateLimit:
                    status_code = 200
                    extensions: dict = {}

                    @property
                    def content(self):
                        raise rws._BodyLimit(reason)

                    def close(self):
                        closed.append(True)

                client = mock.Mock()
                client.get.return_value = LateLimit()
                session = rws._Session(client, httpx, ElementTree, self.cfg())
                with self.assertRaises(rws._Fail) as caught:
                    session.get(rws.PATH_OPMODE)
                self.assertEqual((caught.exception.state, caught.exception.reason), ("failed_read", reason))
                self.assertIsNone(caught.exception.__context__)
                self.assertTrue(session.broken)
                self.assertEqual(closed, [True])
                with self.assertRaises(rws._Fail) as later:
                    session.get(rws.PATH_CTRLSTATE[self.VERSION])
                self.assertEqual(later.exception.reason, "connection unusable")
                self.assertEqual(client.get.call_count, 1)

    def test_body_over_one_mebibyte_is_refused(self):
        self.ctrl.overrides[rws.PATH_OPMODE] = (200, b"x" * (rws.MAX_BODY_BYTES + 1))
        records = self.read(["panel:opmode"])
        self.assertEqual((records[0].state, records[0].error), ("failed_read", "reply too large"))

    def test_slow_body_hits_the_request_deadline(self):
        class SlowStream(httpx.SyncByteStream):
            def __iter__(self):
                for _ in range(20):
                    time.sleep(0.1)
                    yield b" "

        def handler(request):
            self.ctrl.requests.append(request)
            self.ctrl.times.append(time.monotonic())
            return httpx.Response(200, stream=SlowStream())  # streamed, not preloaded

        self.ctrl.handler = handler
        start = time.monotonic()
        records = self.read(["panel:opmode"], connect_timeout=0.2, read_timeout=0.3)
        self.assertLess(time.monotonic() - start, 0.5 + 1.0)
        self.assertEqual((records[0].state, records[0].error), ("failed_read", "timeout"))

    def test_parse_past_the_request_deadline_is_a_timeout(self):
        original = rws._Session._parse

        def slow_parse(session, body):
            time.sleep(0.35)
            return original(session, body)

        with mock.patch.object(rws._Session, "_parse", slow_parse):
            records = self.read(["panel:opmode", "panel:ctrlstate"], connect_timeout=0.1, read_timeout=0.2)
        self.assertEqual([(r.state, r.error) for r in records],
                         [("failed_read", "timeout"), ("failed_read", "connection unusable")])
        self.assertEqual(self.ctrl.targets(), [rws.PATH_OPMODE])

    def test_compressed_reply_is_refused(self):
        def handler(request):
            self.ctrl.requests.append(request)
            self.ctrl.times.append(time.monotonic())
            return httpx.Response(200, headers={"Content-Encoding": "gzip"}, content=b"\x1f\x8b")

        self.ctrl.handler = handler
        records = self.read(["panel:opmode"])
        self.assertEqual((records[0].state, records[0].error), ("failed_read", "compressed reply refused"))

    def test_transport_refuses_any_method_but_get(self):
        inner = mock.Mock()
        transport = rws._capped_transport(httpx, inner, 1.0)
        for method in ("POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
            with self.subTest(method=method):
                with self.assertRaises(rws._BodyLimit):
                    transport.handle_request(httpx.Request(method, "https://127.0.0.1/rw/panel/opmode"))
        inner.handle_request.assert_not_called()

    def test_requests_are_paced_50_ms_apart(self):
        self.read(["panel:ctrlstate", "panel:opmode", "panel:speedratio", "rapid:cycle", "signal:diReady"])
        self.assertGreaterEqual(len(self.ctrl.times), 6)
        gaps = [b - a for a, b in zip(self.ctrl.times, self.ctrl.times[1:])]
        self.assertGreaterEqual(min(gaps), 0.045)

    # -- sessions and credentials

    def test_client_options(self):
        captured = {}
        real = httpx.Client

        def spy(**kwargs):
            captured.update(kwargs)
            return real(**kwargs)

        with mock.patch.object(httpx, "Client", side_effect=spy):
            self.read(["panel:opmode"], username="operator", password="pw-test-1")
        self.assertIs(captured["follow_redirects"], False)
        self.assertIs(captured["trust_env"], False)
        expected_auth = httpx.DigestAuth if self.VERSION == "1.0" else httpx.BasicAuth
        self.assertIsInstance(captured["auth"], expected_auth)
        self.assertNotIn("verify", captured)  # verification lives on the transport below
        self.assertEqual(captured["headers"]["Accept-Encoding"], "identity")
        self.assertEqual(captured["headers"]["Accept"], rws.ACCEPT[self.VERSION])
        timeout = captured["timeout"]
        self.assertEqual((timeout.connect, timeout.read), (3.0, 5.0))
        self.assertIs(self.transport_kwargs[-1]["trust_env"], False)

    def test_no_credentials_means_no_auth_and_no_logout(self):
        captured = {}
        real = httpx.Client

        def spy(**kwargs):
            captured.update(kwargs)
            return real(**kwargs)

        with mock.patch.object(httpx, "Client", side_effect=spy):
            self.read(["panel:opmode"])
        self.assertIsNone(captured["auth"])
        self.assertNotIn("/logout", self.ctrl.targets())

    def test_logout_last_and_errors_swallowed(self):
        self.ctrl.overrides["/logout"] = (200, httpx.ConnectError("gone"))
        records = self.read(["panel:opmode"], username="operator", password="pw-test-2")
        self.assertEqual(records[0].state, "ok")
        self.assertEqual(self.ctrl.targets()[-1], "/logout")

    def test_no_logout_after_a_failed_connect(self):
        self.ctrl.overrides[rws.PATH_OPMODE] = (200, httpx.ConnectError("refused"))
        records = self.read(["panel:opmode", "panel:ctrlstate"], username="operator", password="pw-test-3")
        self.assertEqual([r.state for r in records], ["failed_read", "failed_read"])
        self.assertEqual(self.ctrl.targets(), [rws.PATH_OPMODE])

    def test_client_closed_on_every_path(self):
        closed = []
        real = httpx.Client

        def spy(**kwargs):
            client = real(**kwargs)
            original = client.close

            def close():
                closed.append(True)
                original()

            client.close = close
            return client

        self.ctrl.overrides[rws.PATH_OPMODE] = (200, httpx.ReadTimeout("x"))
        with mock.patch.object(httpx, "Client", side_effect=spy):
            self.read(["panel:opmode"])
            self.read(["panel:ctrlstate"])
        self.assertEqual(closed, [True, True])

    def test_cookies_are_masked_in_logs(self):
        def handler(request):
            self.ctrl.requests.append(request)
            self.ctrl.times.append(time.monotonic())
            response = FakeController._route(self.ctrl, request)
            response.headers["Set-Cookie"] = f"-http-session-={SENTINEL}; path=/"
            return response

        self.ctrl.handler = handler
        with capture_logs() as logs:
            records = self.read(["panel:opmode", "panel:ctrlstate"])
            for name in ("-http-session-", "http-session", "ABBCX"):
                logging.getLogger("httpx.late.child").debug("Cookie: %s=%s", name, SENTINEL)
                logging.getLogger("httpx.late.child").debug("Set-Cookie: %s=%s; path=/", name, SENTINEL)
        self.assertEqual(records[0].state, "ok")
        self.assertNotIn(SENTINEL, logs.getvalue())

    def test_sentinel_credentials_never_leak(self):
        self.ctrl.require_auth = "digest" if self.VERSION == "1.0" else "basic"
        self.ctrl.set_cookie = True
        with capture_logs() as logs:
            settings = self.cfg(username=SENTINEL, password=SENTINEL)
            records = rws.read(settings, ["panel:opmode", "signal:diReady", "bad"])
        self.assertEqual([r.state for r in records], ["ok", "ok", "unsupported"])
        sent = [r.headers.get("authorization", "") for r in self.ctrl.requests]
        self.assertTrue(any(h.startswith("Basic " if self.VERSION == "2.0" else "Digest ") for h in sent))
        text = logs.getvalue() + repr(settings) + str(settings) + "".join(
            repr(r) + json.dumps(r.as_dict()) for r in records)
        self.assertNotIn(SENTINEL, text)
        token = base64.b64encode(f"{SENTINEL}:{SENTINEL}".encode()).decode()
        self.assertNotIn(token, text)

    def test_lock_shared_by_overlapping_reads(self):
        self.call_starts = None  # calls start from threads; pacing is checked elsewhere
        self.ctrl.delay = 0.02
        settings = self.cfg()
        errors = []

        def worker():
            try:
                for _ in range(2):
                    rws.read(settings, ["panel:opmode", "panel:ctrlstate"])
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(3)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
        self.assertEqual(errors, [])
        self.assertEqual(self.ctrl.max_active, 1)

    def test_lock_released_after_exception(self):
        self.call_starts = None
        settings = self.cfg()
        with mock.patch.object(rws, "_scalar", side_effect=ConfigError("record state requires a value")):
            with self.assertRaises(ConfigError):
                rws.read(settings, ["panel:opmode"])
        done = []
        thread = threading.Thread(target=lambda: done.append(rws.read(settings, ["panel:opmode"])))
        thread.start()
        thread.join(10)
        self.assertEqual(done[0][0].state, "ok")

    def test_session_refuses_targets_outside_the_allowed_set(self):
        session = rws._Session(mock.Mock(), httpx, None, self.cfg())
        for target in ("/rw/rapid/symbol/data", "/users", "/rw/iosystem/signals/../x",
                       "/rw/panel/opmode?action=x", "/rw/iosystem/signals/a/b/c/d"):
            with self.subTest(target=target):
                with self.assertRaises(ConfigError):
                    session.get(target)
        session._client.get.assert_not_called()


@unittest.skipUnless(HAVE_LIBS, "rws extra not installed")
class Rws10Test(_RwsBase, unittest.TestCase):
    VERSION = "1.0"

    def test_xml_only_and_entities_refused(self):
        bomb = (
            '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;">]>'
            '<html><li class="pnl-opmode"><span class="opmode">&b;</span></li></html>'
        )
        self.ctrl.overrides[rws.PATH_OPMODE] = (200, bomb.encode())
        records = self.read(["panel:opmode"])
        self.assertEqual((records[0].state, records[0].error), ("failed_read", "malformed reply"))
        # A JSON body is not parsed in 1.0.
        self.ctrl.overrides[rws.PATH_OPMODE] = (
            200, json.dumps({"state": [{"_type": "pnl-opmode", "opmode": "AUTO"}]}).encode())
        records = self.read(["panel:opmode"])
        self.assertEqual((records[0].state, records[0].error), ("failed_read", "malformed reply"))

    def test_no_json_query_parameter(self):
        self.read(["panel:opmode", "signal:diReady"])
        for request in self.ctrl.requests:
            self.assertNotIn("json", request.url.query.decode())

    def test_digest_challenge_then_session_and_logout(self):
        self.ctrl.require_auth = "digest"
        self.ctrl.set_cookie = True
        records = self.read(["panel:opmode", "signal:diReady"], username="operator", password="pw-test-4")
        self.assertEqual([(r.state, r.value) for r in records], [("ok", "AUTO"), ("ok", True)])
        self.assertTrue(self.ctrl.challenged)
        self.assertEqual(self.ctrl.targets()[-1], "/logout")
        self.assertTrue(self.ctrl.requests[-1].headers.get("cookie", "").startswith("-http-session-="))

    def test_503_with_a_session_cookie_is_not_authorised(self):
        self.ctrl.set_cookie = True
        self.ctrl.overrides[rws.PATH_CTRLSTATE["1.0"]] = (503, b"")
        records = self.read(["panel:opmode", "panel:ctrlstate", "panel:speedratio"],
                            username="operator", password="pw-test-6")
        self.assertEqual([(r.state, r.error) for r in records],
                         [("ok", None), ("failed_read", "not authorised"), ("failed_read", "not authorised")])
        # The call stopped on the 503: no logout.
        self.assertEqual(self.ctrl.targets(), [rws.PATH_OPMODE, rws.PATH_CTRLSTATE["1.0"]])

    def test_unit_name_field(self):
        self.assertIn("unitnm", self.ctrl._resource(self.ctrl.signals[0]))

    @staticmethod
    def page(inner: str) -> bytes:
        return ('<html xmlns="http://www.w3.org/1999/xhtml"><body><div class="state"><ul>'
                f"{inner}</ul></div></body></html>").encode()

    def test_only_direct_children_of_top_level_items_are_read(self):
        cases = [
            # A nested li is not an item: one pnl-opmode item, value AUTO.
            ('<li class="pnl-opmode" title="o"><span class="opmode">AUTO</span>'
             '<ul><li class="pnl-opmode"><span class="opmode">MANR</span></li></ul></li>', ("ok", "AUTO")),
            # A span that is not a direct child of the li is not read.
            ('<li class="pnl-opmode" title="o"><div><span class="opmode">MANR</span></div></li>',
             ("failed_read", None)),
            # A direct value span with a child element is malformed.
            ('<li class="pnl-opmode" title="o"><span class="opmode">AUTO<span class="opmode">MANR</span></span></li>',
             ("failed_read", None)),
        ]
        for inner, expected in cases:
            with self.subTest(inner=inner[:60]):
                self.ctrl.overrides[rws.PATH_OPMODE] = (200, self.page(inner))
                record = self.read(["panel:opmode"])[0]
                self.assertEqual((record.state, record.value), expected)

    def test_ce130_r2_child_elements_in_resource_fields_are_malformed(self):
        cases = [(rws.PATH_SPEEDRATIO, 'pnl-speedratio', 'speedratio', 'panel:speedratio'),
                 (rws.PATH_EXECUTION, 'rap-execution', 'cycle', 'rapid:cycle')]
        for path, item_type, field, address in cases:
            self.ctrl.overrides[path] = (200, self.page(
                f'<li class="{item_type}"><span class="{field}">1<b>00</b></span></li>'))
            record = self.read([address])[0]
            self.assertEqual((record.state, record.value, record.error), ("failed_read", None, "malformed reply"))
        path = rws.PATH_SIGNALS + "/Local/Unit1/diReady"
        original = self.ctrl._doc(self.cfg().base_url, [self.ctrl._resource(self.ctrl.signals[0])])
        for field in ("name", "type", "lvalue", "lstate", "phstate"):
            with self.subTest(field=field):
                body = original.replace(f'<span class="{field}">'.encode(), f'<span class="{field}"><b/>'.encode())
                self.ctrl.overrides[path] = (200, body)
                record = self.read(["signal:diReady"])[0]
                self.assertEqual((record.state, record.error), ("failed_read", "malformed reply"))

    def test_depth_cap(self):
        item = '<li class="pnl-opmode" title="o"><span class="opmode">AUTO</span></li>'
        # html/body/div/ul = 4 levels, li 5, span 6.
        shallow = "<div>" * 50 + "</div>" * 50
        self.ctrl.overrides[rws.PATH_OPMODE] = (200, self.page(item + shallow))
        self.assertEqual(self.read(["panel:opmode"])[0].value, "AUTO")
        deep = "<div>" * (rws.MAX_XML_DEPTH) + "</div>" * (rws.MAX_XML_DEPTH)
        self.ctrl.overrides[rws.PATH_OPMODE] = (200, self.page(item + deep))
        record = self.read(["panel:opmode"])[0]
        self.assertEqual((record.state, record.error), ("failed_read", "malformed reply"))

    UPPER = ((b"<li ", b"<LI "), (b"</li>", b"</LI>"), (b"<span ", b"<SPAN "), (b"</span>", b"</SPAN>"),
             (b"<a ", b"<A "), (b"<base ", b"<BASE "), (b"<link ", b"<LINK "))

    def uppercase_tags(self):
        original = self.ctrl._route

        def route(request):
            response = original(request)
            body = response.content
            for lower, upper in self.UPPER:
                body = body.replace(lower, upper)
            headers = {"Content-Type": response.headers["content-type"]} if "content-type" in response.headers else {}
            return httpx.Response(response.status_code, content=body, headers=headers)

        self.ctrl._route = route

    def test_uppercase_xhtml_tags_read_like_lowercase(self):
        self.uppercase_tags()
        addresses = ["panel:ctrlstate", "panel:opmode", "panel:speedratio", "rapid:execstate", "rapid:cycle",
                     "signal:diReady", "signal:doLamp", "signal:aiPressure", "signal:goCode", "signal:diBoth",
                     "signal:nope"]
        records = self.read(addresses)
        self.assertEqual([(r.state, r.value) for r in records],
                         [("ok", "motoron"), ("ok", "AUTO"), ("ok", 80), ("ok", "running"), ("ok", "forever"),
                          ("ok", True), ("ok", False), ("ok", 2.5), ("ok", 7), ("bad_quality", None),
                          ("missing", None)])
        sample = self.ctrl._route(self.ctrl.requests[0]).content  # the rewrite really ran
        self.assertIn(b"<BASE ", sample)
        self.assertIn(b"<LI ", sample)
        self.assertNotIn(b"<li ", sample)

    def test_uppercase_base_is_used_to_resolve_links(self):
        """The list page's next link is relative to its <BASE>; without it the link leaves the path."""
        self.uppercase_tags()
        records = self.read(["signal:diBoth"])
        self.assertEqual((records[0].state, records[0].quality_raw), ("bad_quality", "lstate=simulated"))
        pages = [t for t in self.ctrl.targets() if t.partition("?")[0] == rws.PATH_SIGNALS]
        self.assertEqual(pages[:2], [rws.PATH_SIGNALS, f"{rws.PATH_SIGNALS}?start=4&limit=4"])

    def test_uppercase_next_relations_count(self):
        good = quoteattr(self.GOOD_NEXT)
        foreign = quoteattr(f"http://{FOREIGN}/rw/iosystem/signals")
        cases = [
            (f'<A rel="NEXT" href={good}/>', True),
            (f'<Link rel="next" href={good}/>', True),
            (f'<A rel="next" href={good}/><LINK rel="Next" href={good}/>', True),
            (f'<A rel="next" href={good}/><Link rel="next" href={foreign}/>', False),
            (f'<LINK rel="next" href={quoteattr("/rw/panel/opmode")}/>', False),
        ]
        for raw, followed in cases:
            with self.subTest(raw=raw):
                self.ctrl.requests.clear()
                self.ctrl.times.clear()
                self.call_starts.clear()
                self.ctrl.next_raw = raw
                records = self.read(["signal:diSim", "panel:opmode"])
                pages = [t for t in self.ctrl.targets() if t.partition("?")[0] == rws.PATH_SIGNALS]
                if followed:
                    self.assertEqual([(r.state, r.error) for r in records],
                                     [("bad_quality", "signal is simulated"), ("ok", None)])
                    self.assertEqual(pages[:2], [rws.PATH_SIGNALS, f"{rws.PATH_SIGNALS}?start=4&limit=4"])
                else:
                    self.assertEqual([(r.state, r.error) for r in records],
                                     [("failed_read", "signal list link refused"), ("ok", None)])
                    self.assertEqual(pages, [rws.PATH_SIGNALS])

    def test_items_per_page_cap(self):
        item = '<li class="pnl-opmode" title="o"><span class="opmode">AUTO</span></li>'
        filler = '<li class="other-li"><span class="x">1</span></li>'
        self.ctrl.overrides[rws.PATH_OPMODE] = (200, self.page(item + filler * (rws.MAX_ITEMS_PER_PAGE - 1)))
        self.assertEqual(self.read(["panel:opmode"])[0].value, "AUTO")
        self.ctrl.overrides[rws.PATH_OPMODE] = (200, self.page(item + filler * rws.MAX_ITEMS_PER_PAGE))
        record = self.read(["panel:opmode"])[0]
        self.assertEqual((record.state, record.error), ("failed_read", "malformed reply"))


@unittest.skipUnless(HAVE_LIBS, "rws extra not installed")
class Rws20Test(_RwsBase, unittest.TestCase):
    VERSION = "2.0"

    def test_ce130_r3_different_json_types_are_a_mismatch(self):
        self.ctrl.signals[0]["type"] = False
        resource = self.ctrl._resource(self.ctrl.signals[0])
        resource["type"] = 0
        self.ctrl.overrides[rws.PATH_SIGNALS + "/Local/Unit1/diReady"] = (
            200, self.ctrl._doc(self.cfg().base_url, [resource]))
        record = self.read(["signal:diReady"])[0]
        self.assertEqual((record.state, record.error), ("failed_read", "malformed reply"))

    def test_hal_json_only(self):
        xml = (
            '<html xmlns="http://www.w3.org/1999/xhtml"><body><div class="state"><ul>'
            '<li class="pnl-opmode" title="opmode"><span class="opmode">MANR</span></li></ul></div></body></html>'
        )
        self.ctrl.overrides[rws.PATH_OPMODE] = (200, xml.encode())
        records = self.read(["panel:opmode"])
        self.assertEqual((records[0].state, records[0].error), ("failed_read", "malformed reply"))

    def test_items_are_selected_by_type(self):
        # opmode replies carry an extra pnl-lockstate-li item, which is skipped.
        self.assertEqual(self.read(["panel:opmode"])[0].value, "AUTO")
        body = {"_embedded": {"resources": [{"_type": "unknown-thing", "opmode": "MANR"},
                                            {"_type": "pnl-opmode", "opmode": "MANF"}]}}
        self.ctrl.overrides[rws.PATH_OPMODE] = (200, body)
        self.assertEqual(self.read(["panel:opmode"])[0].value, "MANF")

    def test_406_is_format_not_accepted(self):
        self.ctrl.overrides[rws.PATH_OPMODE] = (406, b"")
        records = self.read(["panel:opmode"])
        self.assertEqual((records[0].state, records[0].error), ("failed_read", "format not accepted"))

    def test_503_is_busy_even_with_a_cookie(self):
        self.ctrl.set_cookie = True
        self.ctrl.overrides[rws.PATH_CTRLSTATE["2.0"]] = (503, b"")
        records = self.read(["panel:opmode", "panel:ctrlstate", "panel:speedratio"],
                            username="operator", password="pw-test-7")
        self.assertEqual([(r.state, r.error) for r in records],
                         [("ok", None), ("failed_read", "controller busy or session limit reached"),
                          ("failed_read", "controller busy or session limit reached")])
        self.assertNotIn("/logout", self.ctrl.targets())

    def test_basic_auth_on_https(self):
        self.ctrl.require_auth = "basic"
        records = self.read(["panel:opmode"], username="operator", password="pw-test-8")
        self.assertEqual(records[0].state, "ok")
        self.assertEqual(self.ctrl.requests[0].url.scheme, "https")
        self.assertTrue(self.ctrl.requests[0].headers["authorization"].startswith("Basic "))

    def test_tls_context(self):
        self.read(["panel:opmode"])
        context = self.transport_kwargs[-1]["verify"]
        self.assertIsInstance(context, ssl.SSLContext)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.minimum_version, ssl.TLSVersion.TLSv1_2)
        self.assertIsNone(context.keylog_filename)

    def test_items_per_page_cap(self):
        many = [{"_type": "other-li", "x": "1"}] * rws.MAX_ITEMS_PER_PAGE
        self.ctrl.overrides[rws.PATH_OPMODE] = (200, {"state": [{"_type": "pnl-opmode", "opmode": "AUTO"}] + many})
        record = self.read(["panel:opmode"])[0]
        self.assertEqual((record.state, record.error), ("failed_read", "malformed reply"))
        self.ctrl.overrides[rws.PATH_OPMODE] = (200, {"state": [{"_type": "pnl-opmode", "opmode": "AUTO"}] + many[1:]})
        self.assertEqual(self.read(["panel:opmode"])[0].value, "AUTO")

    def test_tls_context_never_uses_the_environment_defaults(self):
        calls = []
        real = ssl.SSLContext.load_verify_locations

        def spy(context, cafile=None, capath=None, cadata=None):
            calls.append((cafile, capath))
            return real(context, cafile=cafile, capath=capath, cadata=cadata)

        with mock.patch.object(ssl, "create_default_context", side_effect=AssertionError("not used")):
            with mock.patch.object(ssl.SSLContext, "load_verify_locations", spy):
                context = rws._tls_context(None)
        paths = ssl.get_default_verify_paths()
        for cafile, capath in calls:
            self.assertIn(cafile, (None, paths.openssl_cafile))
            self.assertIn(capath, (None, paths.openssl_capath))
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)

    def test_bad_ca_bundle_is_a_config_error_with_no_chain(self):
        with self.assertRaises(ConfigError) as caught:
            self.read(["panel:opmode"], ca_bundle="/nonexistent/ca-bundle.pem")
        self.assertIsNone(caught.exception.__cause__)
        self.assertIsNone(caught.exception.__context__)

    def test_device_name_field(self):
        self.assertIn("devicenm", self.ctrl._resource(self.ctrl.signals[0]))


@unittest.skipUnless(HAVE_LIBS, "rws extra not installed")
class RwsMixedVersionPacingTest(unittest.TestCase):
    """One target read with RWS 1.0 and then with RWS 2.0: the request spacing is per target."""

    def test_ce130_f7_rws_1_0_then_2_0_on_one_target_stay_50_ms_apart(self):
        from connector_harness import _target

        controllers = {"1.0": FakeController("1.0"), "2.0": FakeController("2.0")}
        now = [100.0]  # a deterministic clock checks the exact minimum without scheduler tolerance
        sleeps = []
        seen = []  # (version, path, clock) of every request

        def sleep(seconds):
            sleeps.append(seconds)
            now[0] += seconds

        def transport_for(version):
            def handler(request):
                seen.append((version, request.url.path, now[0]))
                return controllers[version].handler(request)
            return httpx.MockTransport(handler)

        def settings(version):
            return RwsSettings(host=HOST, rws_version=version, use_https=True, username="operator",
                               password="pw-synthetic-7", poll_interval=0.1, allow_fast_poll=True)

        self.assertEqual(settings("1.0").target_key, settings("2.0").target_key)
        self.assertNotEqual(settings("1.0").source_id, settings("2.0").source_id)
        addresses = ["panel:opmode", "panel:ctrlstate", "panel:speedratio"]
        with mock.patch.object(time, "monotonic", side_effect=lambda: now[0]), \
                mock.patch.object(time, "sleep", side_effect=sleep), \
                mock.patch.object(_target, "_last_start", {}), \
                mock.patch.object(rws, "_PACERS", {}):
            for version in ("1.0", "2.0", "1.0"):
                with mock.patch.object(httpx, "HTTPTransport", side_effect=lambda **kw: transport_for(version)):
                    records = rws.read(settings(version), addresses)
                self.assertEqual([r.state for r in records], ["ok", "ok", "ok"], version)
        self.assertEqual([version for version, _, _ in seen], ["1.0"] * 4 + ["2.0"] * 4 + ["1.0"] * 4)
        self.assertEqual([path for _, path, _ in seen].count("/logout"), 3)
        for index in (3, 7, 11):
            self.assertEqual(seen[index][1], "/logout")
        # Every request, also the first one of the next call, starts 50 ms after the one before.
        gaps = [later[2] - earlier[2] for earlier, later in zip(seen, seen[1:])]
        for gap in gaps:
            self.assertAlmostEqual(gap, 0.05)
        # The poll interval had passed when calls 2 and 3 began: only the request spacing waited.
        self.assertEqual(len(sleeps), 11)
        for seconds in sleeps:
            self.assertAlmostEqual(seconds, 0.05)


@unittest.skipUnless(HAVE_LIBS, "rws extra not installed")
class RwsSettingsTest(unittest.TestCase):
    def test_version_is_required_and_closed(self):
        with self.assertRaises(TypeError):
            RwsSettings(host=HOST)  # no default: there is no auto-detection
        for bad in ("1", "2", "3.0", 1.0, None, "v2.0"):
            with self.subTest(version=bad):
                with self.assertRaises(ConfigError):
                    RwsSettings(host=HOST, rws_version=bad)

    def test_version_1_defaults(self):
        with self.assertRaises(ConfigError):
            RwsSettings(host=HOST, rws_version="1.0")  # http by default needs allow_insecure
        with capture_logs(logging.WARNING) as logs:
            plain = RwsSettings(host=HOST, rws_version="1.0", allow_insecure=True)
        self.assertIn("plain http", logs.getvalue())
        self.assertEqual((plain.use_https, plain.port, plain.auth_scheme), (False, 80, "digest"))
        secure = RwsSettings(host=HOST, rws_version="1.0", use_https=True)
        self.assertEqual((secure.port, secure.auth_scheme), (443, "digest"))
        RwsSettings(host=HOST, rws_version="1.0", use_https=True, auth_scheme="basic", username="u", password="p")
        with self.assertRaises(ConfigError):
            RwsSettings(host=HOST, rws_version="1.0", allow_insecure=True, auth_scheme="basic")

    def test_version_2_defaults(self):
        settings = RwsSettings(host=HOST, rws_version="2.0")
        self.assertEqual((settings.use_https, settings.port, settings.auth_scheme), (True, 443, "basic"))
        for kw in ({"use_https": False, "allow_insecure": True}, {"auth_scheme": "digest"}):
            with self.subTest(kw=kw):
                with self.assertRaises(ConfigError):
                    RwsSettings(host=HOST, rws_version="2.0", **kw)

    def test_ipv6_refused(self):
        for host in ("::1", "2001:db8::5"):
            for version in ("1.0", "2.0"):
                with self.subTest(host=host, version=version):
                    with self.assertRaises(ConfigError):
                        RwsSettings(host=host, rws_version=version, allow_insecure=True)


@unittest.skipUnless(HAVE_LIBS, "rws extra not installed")
class RwsLoopbackTest(unittest.TestCase):
    """A real HTTP server on 127.0.0.1 (no MockTransport): httpx and httpcore run for real."""

    # Cookie values that are never registered as secrets: only cookie masking can hide them.
    COOKIES = {"-http-session-": "zzckA" + "91f3e7", "http-session": "zzckB" + "2c84d0", "ABBCX": "zzckC" + "7a15b2"}

    def setUp(self):
        import http.server

        test = self
        self.times = []
        self.paths = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                test.times.append(time.monotonic())
                test.paths.append(self.path)
                if "authorization" not in {k.lower() for k in self.headers.keys()}:
                    self.send_response(401)
                    self.send_header("WWW-Authenticate", 'Digest realm="validusers@robapi.abb", nonce="n1", qop="auth"')
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if self.path == "/logout":
                    body = b""
                else:
                    body = xml_doc(f"http://{HOST}:{test.port}",
                                   [{"_type": "pnl-opmode", "_title": "opmode", "opmode": "AUTO"}])
                self.send_response(200)
                self.send_header("Content-Type", "application/xhtml+xml")
                for name, value in test.COOKIES.items():
                    self.send_header("Set-Cookie", f"{name}={value}; path=/")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.server = http.server.ThreadingHTTPServer((HOST, 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def test_cookies_masked_through_a_real_connection(self):
        from connector_harness import _redact

        for value in self.COOKIES.values():
            self.assertNotIn(value, _redact._secrets)
        settings = RwsSettings(host=HOST, port=self.port, rws_version="1.0", allow_insecure=True,
                               username="operator", password=SENTINEL, poll_interval=0.1, allow_fast_poll=True)
        with capture_logs() as logs:
            records = rws.read(settings, ["panel:opmode"])
        text = logs.getvalue()
        self.assertEqual((records[0].state, records[0].value), ("ok", "AUTO"))
        self.assertIn("httpcore", text)  # the library's own debug lines were produced
        self.assertIn("Set-Cookie", text)
        for value in self.COOKIES.values():
            self.assertNotIn(value, text)
        self.assertNotIn(SENTINEL, text)
        # Challenge, authorised retry, logout: each at least 50 ms after the previous one.
        self.assertEqual(self.paths, [rws.PATH_OPMODE, rws.PATH_OPMODE, "/logout"])
        gaps = [b - a for a, b in zip(self.times, self.times[1:])]
        self.assertGreaterEqual(min(gaps), 0.045)


if __name__ == "__main__":
    unittest.main()
