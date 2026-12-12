"""Firewall policy tools for the egress gateway (see flarevm_mcp/fwpolicy.py for the semantics).

The policy lives in a file owned by the server's user; the root helper compiles it with its own
root-owned copy of fwpolicy.py and loads it atomically (nftables chain swap, dnsmasq, Suricata rule
reload). Changes made while egress is down are applied by the next egress_start.
"""
import collections
import json
import os

from .. import egress, fwpolicy
from ..registry import ToolError, tool
from ..winrm_client import run_ps_async

_RULE_PROPS = {
    'id': {'type': 'string', 'description': 'Rule id ([a-z0-9][a-z0-9_-]{0,31}); generated if omitted'},
    'action': {'type': 'string', 'enum': list(fwpolicy.ACTIONS)},
    'to': {'type': 'array', 'items': {'type': 'string'}, 'maxItems': fwpolicy.MAX_TO,
           'description': 'IPv4 addresses/CIDRs and/or domain names (a domain covers all its subdomains). '
                          'Empty = any destination.'},
    'proto': {'type': 'string', 'enum': list(fwpolicy.PROTOS), 'default': 'any'},
    'ports': {'type': 'array', 'items': {'type': ['string', 'integer']}, 'maxItems': fwpolicy.MAX_PORTS,
              'description': 'e.g. [443, "8000-8100"] (needs proto tcp or udp)'},
    'strict': {'type': 'boolean', 'default': False,
               'description': 'drop/reject with domains: also block every address the names resolve to (catches '
                              'raw TCP to hard-coded IPs, may over-block shared CDNs)'},
    'comment': {'type': 'string', 'maxLength': 200},
}
_SEMANTICS = ('Precedence is by action, not order: drop/reject > simulate > allow > the default. Domains are '
              'enforced in DNS, TLS SNI and HTTP Host; addresses in nftables.')


def _norm(fn, *a):
    try:
        return fn(*a)
    except fwpolicy.PolicyError as exc:
        raise ToolError(str(exc)) from None


async def _store_and_apply(st, policy):
    norm = _norm(egress.write_policy, st, policy)
    out = {"policy": fwpolicy.public_policy(norm)}
    if st.get("state") != "up":
        out["applied"] = "stored; egress is down, it applies at the next egress_start"
        return out
    await egress.ctl("policy", "apply")
    out["applied"] = "loaded atomically (nftables, dnsmasq, Suricata, mitmproxy)"
    try:   # cached answers would bypass new name rules until they expire
        await run_ps_async("Clear-DnsClientCache", timeout=20)
        out["vm_dns_cache"] = "cleared"
    except Exception as exc:  # VM unreachable: the host side is already in force
        out["vm_dns_cache"] = "not cleared ({})".format(exc)
    return out


@tool(
    'fw_policy',
    description='Get, replace or reset the whole egress firewall policy {default, rules[]}. ' + _SEMANTICS +
                ' default: drop | reject | simulate | allow. reset = default drop, no rules (isolated).',
    schema={'type': 'object',
            'properties': {'action': {'type': 'string', 'enum': ['get', 'set', 'reset'], 'default': 'get'},
                           'policy': {'type': 'object', 'description': 'For set: {"default": ..., "rules": [...]}'}},
            'required': []},
    timeout=120,
    untrusted=False,
    category='firewall',
)
async def _handle_fw_policy(args):
    st = await egress.status()
    action = args.get("action", "get")
    if action == "get":
        pol = egress.read_policy(st)
        applied = egress.applied_policy(st)
        res = {"policy": fwpolicy.public_policy(pol), "egress": st.get("state")}
        if applied is not None:
            res["applied_matches_stored"] = applied["policy"] == fwpolicy.public_policy(pol)
        return res
    if action == "reset":
        return await _store_and_apply(st, {"default": "drop", "rules": []})
    if not isinstance(args.get("policy"), dict):
        raise ToolError("set needs a policy object")
    return await _store_and_apply(st, args["policy"])


@tool(
    'fw_rule',
    description='Add, replace or remove one egress firewall rule. ' + _SEMANTICS + ' simulate sends the traffic '
                'to local fakes (HTTP(S) answered by mitmproxy, other ports by INetSim) and never to the internet.',
    schema={'type': 'object',
            'properties': dict({'op': {'type': 'string', 'enum': ['add', 'replace', 'remove']}}, **_RULE_PROPS),
            'required': ['op']},
    timeout=120,
    untrusted=False,
    category='firewall',
)
async def _handle_fw_rule(args):
    st = await egress.status()
    pol = fwpolicy.public_policy(egress.read_policy(st))
    op = args["op"]
    rid = (args.get("id") or "").strip().lower()
    ids = [r["id"] for r in pol["rules"]]
    if op == "remove":
        if rid not in ids:
            raise ToolError("no rule with id {!r}; existing: {}".format(rid, ", ".join(ids) or "none"))
        pol["rules"] = [r for r in pol["rules"] if r["id"] != rid]
        return await _store_and_apply(st, pol)
    if not args.get("action"):
        raise ToolError("{} needs an action".format(op))
    if not rid:
        n = 1
        while "r{}".format(n) in ids:
            n += 1
        rid = "r{}".format(n)
    rule = {k: args[k] for k in ("action", "to", "proto", "ports", "strict", "comment") if k in args}
    rule["id"] = rid
    _norm(fwpolicy.normalize_rule, rule)
    if op == "add":
        if rid in ids:
            raise ToolError("rule {!r} exists; use op=replace".format(rid))
        pol["rules"].append(rule)
    else:
        if rid not in ids:
            raise ToolError("no rule with id {!r} to replace".format(rid))
        pol["rules"] = [rule if r["id"] == rid else r for r in pol["rules"]]
    return await _store_and_apply(st, pol)


@tool(
    'fw_default',
    description='Set what happens to connections no rule matches: drop (isolated), reject (fast refusal), '
                'simulate (fake services) or allow (real internet).',
    schema={'type': 'object', 'properties': {'value': {'type': 'string', 'enum': list(fwpolicy.DEFAULTS)}},
            'required': ['value']},
    timeout=120,
    untrusted=False,
    category='firewall',
)
async def _handle_fw_default(args):
    st = await egress.status()
    pol = fwpolicy.public_policy(egress.read_policy(st))
    pol["default"] = args["value"]
    return await _store_and_apply(st, pol)


@tool(
    'fw_test',
    description='Dry run: what would the stored policy do with a new connection to this destination? Give a '
                'domain and/or an IPv4 address, plus proto/port. Shows the deciding rule and which layers enforce it.',
    schema={'type': 'object',
            'properties': {'name': {'type': 'string', 'description': 'Domain (as in DNS / TLS SNI / HTTP Host)'},
                           'ip': {'type': 'string', 'description': 'Destination IPv4 address'},
                           'proto': {'type': 'string', 'enum': ['tcp', 'udp', 'icmp'], 'default': 'tcp'},
                           'port': {'type': 'integer', 'minimum': 1, 'maximum': 65535}},
            'required': []},
    timeout=60,
    untrusted=False,
    category='firewall',
)
async def _handle_fw_test(args):
    if not args.get("name") and not args.get("ip"):
        raise ToolError("give a name and/or an ip")
    st = await egress.status()
    pol = egress.read_policy(st)
    try:
        d = fwpolicy.decide(pol, ip=args.get("ip"), name=args.get("name"), proto=args.get("proto", "tcp"),
                            port=args.get("port"))
    except (ValueError, fwpolicy.PolicyError) as exc:
        raise ToolError(str(exc)) from None
    layers = {
        "drop": "nftables (addresses), dnsmasq NXDOMAIN + Suricata TLS SNI / HTTP Host (names)",
        "reject": "as drop, answered with TCP reset / ICMP admin-prohibited",
        "simulate": "dnsmasq answers {} for names; nftables sends it to mitmproxy (80/443) or INetSim".format(
            fwpolicy.SIM_IP),
        "allow": "dnsmasq resolves the name into the rule's address set; nftables forwards it (NAT); "
                 "Suricata still logs it",
    }
    d["enforced_by"] = layers[d["action"]]
    if args.get("ip") and not args.get("name"):
        d["note"] = ("address only: if it was resolved from a domain that an allow/strict rule lists, the live "
                     "address set decides; pass name too to see that")
    return d


@tool(
    'fw_hits',
    description='How often each firewall rule fired: nftables new-connection counters per rule (they restart '
                'whenever the policy is re-applied), Suricata name-rule alerts and mitmproxy decisions '
                '(simulated / blocked HTTP(S)), both since egress started logging.',
    schema={'type': 'object', 'properties': {}, 'required': []},
    timeout=60,
    category='firewall',
)
async def _handle_fw_hits(args):
    st = await egress.status()
    res = {"egress": st.get("state")}
    if st.get("state") == "up":
        h = await egress.ctl("hits")
        res["connections"] = {k[4:]: int(v) for k, v in h.items() if k.startswith("hit_")}
    applied = egress.applied_policy(st) or {}
    sids = applied.get("sids", {})
    names = collections.Counter()
    eve = st.get("suricata_eve")
    if eve and os.path.isfile(eve):
        for line in egress.tail_lines(eve, lines=200000, contains='"event_type":"alert"'):
            try:
                a = json.loads(line).get("alert", {})
            except ValueError:
                continue
            rid = sids.get(str(a.get("signature_id")))
            if rid:
                names["{} ({})".format(rid, a.get("action"))] += 1
    res["name_rules"] = dict(names)
    proxy = collections.Counter()
    data = st.get("data")
    if data:
        for line in egress.tail_lines(os.path.join(data, "logs", "http.jsonl"), lines=200000):
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            if ev.get("event") in ("simulated", "blocked"):
                proxy["{} {}".format(ev.get("rule") or "default", ev["event"])] += 1
    res["proxy"] = dict(proxy)
    return res
