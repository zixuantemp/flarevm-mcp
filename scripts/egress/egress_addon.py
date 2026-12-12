"""mitmproxy addon for the FlareVM egress gateway: enforces the firewall policy on intercepted and
simulated HTTP(S) and logs one JSON line per flow.

Run by flarevm-egressctl inside mitmweb (connection_strategy=lazy, so nothing is sent upstream before
the request hook has decided). Environment:
  FLAREVM_EGRESS_POLICY  the applied policy (compiled by the root helper), re-read when it changes
  FLAREVM_FWPOLICY_DIR   directory of the root-owned fwpolicy.py (same decisions as every other layer)
  FLAREVM_EGRESS_DATA    data directory; flows are logged to logs/http.jsonl
Decisions: simulate -> local fake answer (INetSim's fake files by extension), drop/reject -> kill,
allow -> forward.
"""
import json
import os
import pathlib
import sys
import time

from mitmproxy import http

sys.path.insert(0, os.environ.get("FLAREVM_FWPOLICY_DIR", "/usr/local/share/flarevm-egress"))
import fwpolicy  # noqa: E402

DATA = pathlib.Path(os.environ.get("FLAREVM_EGRESS_DATA") or pathlib.Path(__file__).resolve().parent)
POLICY = pathlib.Path(os.environ.get("FLAREVM_EGRESS_POLICY", "/run/flarevm-egress/policy/applied.json"))
LOG = DATA / "logs" / "http.jsonl"
FAKEFILES = pathlib.Path("/var/lib/inetsim/http/fakefiles")
FAKE_BY_EXT = {
    "txt": ("sample.txt", "text/plain"), "htm": ("sample.html", "text/html"),
    "html": ("sample.html", "text/html"), "php": ("sample.html", "text/html"),
    "gif": ("sample.gif", "image/gif"), "jpg": ("sample.jpg", "image/jpeg"),
    "jpeg": ("sample.jpg", "image/jpeg"), "png": ("sample.png", "image/png"),
    "bmp": ("sample.bmp", "image/x-ms-bmp"), "ico": ("favicon.ico", "image/x-icon"),
    "exe": ("sample_gui.exe", "application/x-msdos-program"),
    "com": ("sample_gui.exe", "application/x-msdos-program"),
}
_FALLBACK_HTML = b"<html><head><title>FlareVM</title></head><body>simulated</body></html>\n"

# Fail closed: until a policy has been read, everything is treated as the safest default.
_state = {"mtime": None, "policy": {"version": 1, "default": "drop", "rules": []}}


def _policy():
    try:
        m = POLICY.stat().st_mtime
    except FileNotFoundError:
        return _state["policy"]          # mid-swap or not applied yet: keep the last one
    if m != _state["mtime"]:
        try:
            raw = json.loads(POLICY.read_text())
            _state["policy"] = fwpolicy.normalize_policy(raw["policy"])
            _state["mtime"] = m
        except (OSError, ValueError, KeyError) as e:
            _log(event="policy_error", err=str(e))
    return _state["policy"]


def _log(**rec):
    rec["ts"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    with LOG.open("a") as f:
        f.write(json.dumps(rec) + "\n")


def _dst(flow):
    a = flow.server_conn.address
    return (a[0], a[1]) if a else (None, None)


def _decide(flow, name):
    ip, port = _dst(flow)
    try:
        return fwpolicy.decide(_policy(), ip=ip, name=name or None, proto="tcp", port=port)
    except (ValueError, fwpolicy.PolicyError):
        # A name the policy cannot parse (e.g. an IP literal in Host): decide on the address only.
        return fwpolicy.decide(_policy(), ip=ip, name=None, proto="tcp", port=port)


def _base(flow):
    r = flow.request
    ip, port = _dst(flow)
    return dict(id=flow.id, client=flow.client_conn.peername[0] if flow.client_conn.peername else None,
                dst="{}:{}".format(ip, port) if ip else None, sni=flow.client_conn.sni,
                method=r.method, url=r.pretty_url, ua=r.headers.get("user-agent"),
                req_bytes=len(r.raw_content or b""))


def _fake_response(flow):
    path = flow.request.path.split("?", 1)[0]
    ext = path.rsplit(".", 1)[-1].lower() if "." in path.rsplit("/", 1)[-1] else "html"
    fname, ctype = FAKE_BY_EXT.get(ext, ("sample.html", "text/html"))
    try:
        body = (FAKEFILES / fname).read_bytes()
    except OSError:
        body, ctype = _FALLBACK_HTML, "text/html"
    return http.Response.make(200, body, {"Content-Type": ctype, "Server": "Microsoft-IIS/10.0"})


def request(flow: http.HTTPFlow):
    d = _decide(flow, flow.request.pretty_host or flow.client_conn.sni)
    flow.metadata["fw"] = d
    if d["action"] == "simulate":
        flow.response = _fake_response(flow)
        _log(event="simulated", rule=d["rule"], why=d["why"], **_base(flow))
    elif d["action"] in ("drop", "reject"):
        _log(event="blocked", action=d["action"], rule=d["rule"], why=d["why"], **_base(flow))
        flow.kill()


def response(flow: http.HTTPFlow):
    d = flow.metadata.get("fw") or {}
    if d.get("action") == "simulate":
        return
    _log(event="http", status=flow.response.status_code, rule=d.get("rule"),
         resp_type=flow.response.headers.get("content-type"),
         resp_bytes=len(flow.response.raw_content or b""), **_base(flow))


def error(flow: http.HTTPFlow):
    d = flow.metadata.get("fw") or {}
    _log(event="error", err=str(flow.error), rule=d.get("rule"), **_base(flow))


def tls_failed_client(data):
    # The client refused our certificate: CA not trusted by that program, or certificate pinning.
    _log(event="tls_failed_client", sni=data.context.client.sni,
         client=data.context.client.peername[0] if data.context.client.peername else None,
         err=str(data.conn.error))


def tcp_start(flow):
    # Non-HTTP traffic on an intercepted/simulated port: only an explicit allow may reach upstream.
    a = flow.server_conn.address
    try:
        d = fwpolicy.decide(_policy(), ip=a[0] if a else None, name=flow.client_conn.sni or None,
                            proto="tcp", port=a[1] if a else None)
    except (ValueError, fwpolicy.PolicyError):
        d = {"action": _policy()["default"], "rule": None}
    _log(event="tcp_raw", action=d["action"], rule=d["rule"],
         client=flow.client_conn.peername[0] if flow.client_conn.peername else None,
         dst="{}:{}".format(a[0], a[1]) if a else None, sni=flow.client_conn.sni)
    if d["action"] != "allow":
        flow.kill()
