"""mitmproxy addon for FlareVM egress: domain blocklist + JSONL log of every flow.

Run by flarevm-egressctl inside mitmweb. FLAREVM_EGRESS_DATA names the data directory:
block-domains.txt there (one domain per line, subdomains included) is re-read on change, and
every flow is appended to logs/http.jsonl.
"""
import json
import os
import pathlib
import time

from mitmproxy import http

D = pathlib.Path(os.environ.get("FLAREVM_EGRESS_DATA") or pathlib.Path(__file__).resolve().parent)
BLOCKFILE = D / "block-domains.txt"
LOG = D / "logs" / "http.jsonl"

_cache = {"mtime": None, "doms": []}


def _domains():
    try:
        m = BLOCKFILE.stat().st_mtime
    except FileNotFoundError:
        return []
    if m != _cache["mtime"]:
        lines = BLOCKFILE.read_text().splitlines()
        _cache["doms"] = [l.strip().lower().lstrip(".") for l in lines
                          if l.strip() and not l.lstrip().startswith("#")]
        _cache["mtime"] = m
    return _cache["doms"]


def _blocked(host):
    host = (host or "").lower().rstrip(".")
    return any(host == d or host.endswith("." + d) for d in _domains())


def _log(**rec):
    rec["ts"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    with LOG.open("a") as f:
        f.write(json.dumps(rec) + "\n")


def _base(flow):
    r = flow.request
    return dict(id=flow.id, client=flow.client_conn.peername[0] if flow.client_conn.peername else None,
                dst=f"{flow.server_conn.address[0]}:{flow.server_conn.address[1]}" if flow.server_conn.address else None,
                sni=flow.client_conn.sni, method=r.method, url=r.pretty_url,
                ua=r.headers.get("user-agent"), req_bytes=len(r.raw_content or b""))


def request(flow: http.HTTPFlow):
    if _blocked(flow.request.pretty_host) or _blocked(flow.client_conn.sni):
        flow.response = http.Response.make(403, b"blocked by flarevm egress\n", {"Content-Type": "text/plain"})
        flow.metadata["egress_blocked"] = True
        _log(event="blocked", **_base(flow))


def response(flow: http.HTTPFlow):
    if flow.metadata.get("egress_blocked"):
        return
    _log(event="http", status=flow.response.status_code,
         resp_type=flow.response.headers.get("content-type"),
         resp_bytes=len(flow.response.raw_content or b""), **_base(flow))


def error(flow: http.HTTPFlow):
    _log(event="error", err=str(flow.error), **_base(flow))


def tls_failed_client(data):
    # client refused our cert: CA not trusted by that program, or cert pinning
    _log(event="tls_failed_client", sni=data.context.client.sni,
         client=data.context.client.peername[0] if data.context.client.peername else None,
         err=str(data.conn.error))


def tcp_start(flow):
    _log(event="tcp_raw", client=flow.client_conn.peername[0] if flow.client_conn.peername else None,
         dst=f"{flow.server_conn.address[0]}:{flow.server_conn.address[1]}" if flow.server_conn.address else None,
         sni=flow.client_conn.sni)
