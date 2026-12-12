"""Firewall policy for the FlareVM egress gateway: model, validation, decisions, compilation.

Standard library only. The same file is used by
  * the MCP server (validate, store, ``fw_test``),
  * the mitmproxy addon (per-flow decisions for intercepted / simulated HTTP(S)),
  * the root helper, from a root-owned copy:  ``python3 -I fwpolicy.py compile ...``
so every layer applies exactly the same semantics.

Semantics
---------
A rule says what happens to new connections from the VM to its ``to`` destinations:
  * ``to``: IPv4 addresses/CIDRs and/or domain names. A name matches itself and every subdomain,
    wherever the name is visible: DNS queries, TLS SNI, HTTP Host. Empty = any destination.
  * ``proto`` (any|tcp|udp|icmp) and ``ports`` narrow the rule.
  * ``action``: drop | reject | simulate | allow.
Precedence is by action tier, not by order: **block (drop/reject) > simulate > allow > default**.
Within a tier the first matching rule (file order) is the one reported. Tiers are used (not
first-match) because Suricata always evaluates pass before drop and dnsmasq always picks the longest
matching name; "block wins" can be enforced identically on every layer.

Where each part is enforced (see compile_policy):
  * nftables ``fw`` chain (nat/prerouting: runs once per new connection): CIDR rules, the IP sets
    that dnsmasq fills for allowed (and ``strict`` blocked) domains, the simulate range, the default.
  * dnsmasq: blocked names -> NXDOMAIN, simulated names -> 198.18.0.1, allowed names -> resolved
    upstream into the rule's IP set; unlisted names follow the default.
  * Suricata (inline): blocked names by TLS SNI / HTTP Host (catches hard-coded IPs), and with a
    drop/reject default, TLS/HTTP to domain-allowed IPs whose name is not allowed (shared CDNs).
  * mitmproxy: simulated HTTP(S) is answered locally (never reaches the internet).
  * INetSim: simulated non-HTTP services; unknown ports go to its catch-all.
"""
import ipaddress
import json
import os
import re
import sys

ACTIONS = ("drop", "reject", "simulate", "allow")
DEFAULTS = ACTIONS
PROTOS = ("any", "tcp", "udp", "icmp")
TIER = {"drop": 0, "reject": 0, "simulate": 1, "allow": 2}
PROFILES = {"isolated": "drop", "simulated": "simulate", "internet": "allow"}

SIM_NET = "198.18.0.0/15"          # RFC 2544 benchmarking range: never routed, used for fake answers
SIM_IP = "198.18.0.1"
MAX_RULES = 200
MAX_TO = 64
MAX_PORTS = 32
SID_BASE = 4100000
SET_TIMEOUT = "24h"                # Windows caches DNS for at most a day
# A reject issued in prerouting never produced a TCP reset on the wire (verified live): the nat chain
# marks the connection and the forward-hook filter chain rejects it. Bits 0xf00 are unused by
# Tailscale (0xff0000) and Docker.
REJECT_MARK = "0x00000500"
REJECT_MASK = "0x00000f00"

_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_LABEL_RE = re.compile(r"^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$")
_ALWAYS_DROPPED = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4")]
_SIM = ipaddress.ip_network(SIM_NET)

# Ports INetSim serves on the gateway (http/https/dns are handled by mitmproxy / dnsmasq).
INETSIM_TCP = (7, 9, 13, 17, 19, 21, 25, 37, 79, 110, 113, 465, 990, 995, 6667)
INETSIM_UDP = (7, 9, 13, 17, 19, 37, 69, 123, 514)
INETSIM_DUMMY_PORT = 1


class PolicyError(ValueError):
    """Invalid policy (message is safe to show to the user)."""


# ── validation ───────────────────────────────────────────────────────────────
def norm_domain(value):
    d = str(value).strip().lower()
    if d.endswith("."):
        d = d[:-1]
    if "*" in d:
        raise PolicyError("{!r}: no wildcards needed, a domain already matches all its subdomains".format(value))
    if not (0 < len(d) <= 253) or not all(_LABEL_RE.match(lbl) for lbl in d.split(".")):
        raise PolicyError("not a valid domain name: {!r}".format(value))
    if "." not in d:
        raise PolicyError("{!r}: give a full domain (at least two labels)".format(value))
    return d


def norm_cidr(value):
    try:
        net = ipaddress.ip_network(str(value).strip(), strict=False)
    except ValueError:
        return None
    if net.version != 4:
        raise PolicyError("{}: only IPv4 is supported (IPv6 from the VM is always dropped)".format(value))
    for p in _ALWAYS_DROPPED:
        if net.overlaps(p):
            raise PolicyError("{} overlaps {}, which the baseline always drops (LAN/private/"
                              "multicast); no rule can open it".format(net, p))
    if net.overlaps(_SIM):
        raise PolicyError("{} overlaps {}, reserved for simulated answers".format(net, SIM_NET))
    return str(net.network_address) if net.prefixlen == 32 else str(net)


def norm_ports(values, proto):
    if not values:
        return []
    if proto not in ("tcp", "udp"):
        raise PolicyError("ports need proto tcp or udp")
    if len(values) > MAX_PORTS:
        raise PolicyError("at most {} port entries per rule".format(MAX_PORTS))
    out = []
    for v in values:
        s = str(v).strip()
        m = re.match(r"^(\d{1,5})(?:-(\d{1,5}))?$", s)
        if not m:
            raise PolicyError("bad port {!r} (use 443 or 8000-8100)".format(v))
        a, b = int(m.group(1)), int(m.group(2) or m.group(1))
        if not (1 <= a <= b <= 65535):
            raise PolicyError("bad port range {!r}".format(v))
        out.append([a, b])
    return out


def normalize_rule(r, index=0):
    if not isinstance(r, dict):
        raise PolicyError("rule {} is not an object".format(index))
    unknown = set(r) - {"id", "action", "to", "proto", "ports", "strict", "comment"}
    if unknown:
        raise PolicyError("rule {}: unknown field(s) {}".format(index, ", ".join(sorted(unknown))))
    rid = str(r.get("id") or "").strip().lower()
    if not _ID_RE.match(rid):
        raise PolicyError("rule {}: id must match [a-z0-9][a-z0-9_-]{{0,31}}".format(index))
    action = r.get("action")
    if action not in ACTIONS:
        raise PolicyError("rule {}: action must be one of {}".format(rid, ", ".join(ACTIONS)))
    proto = r.get("proto") or "any"
    if proto not in PROTOS:
        raise PolicyError("rule {}: proto must be one of {}".format(rid, ", ".join(PROTOS)))
    to = r.get("to") or []
    if isinstance(to, str):
        to = [to]
    if len(to) > MAX_TO:
        raise PolicyError("rule {}: at most {} destinations".format(rid, MAX_TO))
    cidrs, domains = [], []
    for t in to:
        c = norm_cidr(t)
        if c is not None:
            cidrs.append(c)
        else:
            domains.append(norm_domain(t))
    try:
        ports = norm_ports(r.get("ports") or [], proto)
    except PolicyError as e:
        raise PolicyError("rule {}: {}".format(rid, e)) from None
    strict = bool(r.get("strict", False))
    if strict and not (domains and TIER[action] == 0):
        raise PolicyError("rule {}: strict only applies to drop/reject rules with domains".format(rid))
    if action == "simulate" and domains and (ports or proto != "any"):
        raise PolicyError("rule {}: a simulated domain is answered with a fake address for every "
                          "port, so it cannot be narrowed by proto/ports".format(rid))
    comment = str(r.get("comment") or "")[:200]
    return {"id": rid, "action": action, "to": cidrs + domains, "cidrs": cidrs, "domains": domains,
            "proto": proto, "ports": ports, "strict": strict, "comment": comment}


def normalize_policy(p):
    if not isinstance(p, dict):
        raise PolicyError("policy must be an object")
    unknown = set(p) - {"version", "default", "rules"}
    if unknown:
        raise PolicyError("unknown policy field(s) {}".format(", ".join(sorted(unknown))))
    default = p.get("default", "drop")
    if default not in DEFAULTS:
        raise PolicyError("default must be one of {}".format(", ".join(DEFAULTS)))
    rules = p.get("rules") or []
    if not isinstance(rules, list) or len(rules) > MAX_RULES:
        raise PolicyError("rules must be a list of at most {}".format(MAX_RULES))
    out, seen = [], set()
    for i, r in enumerate(rules):
        n = normalize_rule(r, i)
        if n["id"] in seen:
            raise PolicyError("duplicate rule id {}".format(n["id"]))
        seen.add(n["id"])
        out.append(n)
    return {"version": 1, "default": default, "rules": out}


def public_rule(n):
    """Rule as stored / shown (without the derived cidrs/domains split)."""
    r = {"id": n["id"], "action": n["action"], "to": n["to"], "proto": n["proto"]}
    if n["ports"]:
        r["ports"] = ["{}".format(a) if a == b else "{}-{}".format(a, b) for a, b in n["ports"]]
    if n["strict"]:
        r["strict"] = True
    if n["comment"]:
        r["comment"] = n["comment"]
    return r


def public_policy(p):
    return {"version": 1, "default": p["default"], "rules": [public_rule(r) for r in p["rules"]]}


# ── decisions ────────────────────────────────────────────────────────────────
def domain_covers(rule_domain, name):
    return name == rule_domain or name.endswith("." + rule_domain)


def _match(rule, ip, name, proto, port):
    if rule["proto"] != "any" and proto != rule["proto"]:
        return None
    if rule["ports"]:
        if port is None or not any(a <= port <= b for a, b in rule["ports"]):
            return None
    if not rule["to"]:
        return "any destination"
    if ip is not None:
        for c in rule["cidrs"]:
            if ip in ipaddress.ip_network(c):
                return "address {}".format(c)
    if name:
        for d in rule["domains"]:
            if domain_covers(d, name):
                return "name {}".format(d)
    return None


def decide(policy, ip=None, name=None, proto="tcp", port=None):
    """Decision for a new connection: ``{action, rule, why, tier}``. ``rule`` is None for the default.

    ``ip`` may be a str; ``name`` is the DNS/SNI/Host name if known. An address that a domain rule's
    name resolved to only matches if ``name`` is given (the live IP sets are not visible here)."""
    ipa = ipaddress.ip_address(ip) if ip else None
    nm = norm_domain(name) if name else None
    if ipa is not None and ipa in _SIM:
        return {"action": "simulate", "rule": None, "tier": "simulate",
                "why": "{} is in the simulate range (a simulated name resolved to it)".format(ip)}
    best = None
    for r in policy["rules"]:
        why = _match(r, ipa, nm, proto, port)
        if why and (best is None or TIER[r["action"]] < TIER[best[0]["action"]]):
            best = (r, why)
    if best:
        r, why = best
        return {"action": r["action"], "rule": r["id"], "why": why,
                "tier": "block" if TIER[r["action"]] == 0 else r["action"]}
    return {"action": policy["default"], "rule": None, "why": "no rule matched", "tier": "default"}


# ── compilation ──────────────────────────────────────────────────────────────
def _set_name(rule_id):
    return "fwd_" + rule_id.replace("-", "_")


def _l4(rule):
    """nft protocol/port qualifier for a rule (string, may be empty)."""
    if rule["proto"] == "any":
        return ""
    if rule["proto"] == "icmp":
        return "ip protocol icmp"
    if not rule["ports"]:
        return "meta l4proto {}".format(rule["proto"])
    items = ", ".join(str(a) if a == b else "{}-{}".format(a, b) for a, b in rule["ports"])
    return "{} dport {{ {} }}".format(rule["proto"], items)


def _sim_verdicts(match, ctx):
    """Rules that send a matching new connection to the local fakes instead of the internet."""
    gw, mitm = ctx["gw"], ctx["mitm_port"]
    tcp_ports = ", ".join(str(p) for p in INETSIM_TCP)
    udp_ports = ", ".join(str(p) for p in INETSIM_UDP)
    m = (match + " ").lstrip()
    return [
        "{}tcp dport {{ 80, 443 }} counter redirect to :{}".format(m, mitm),
        "{}tcp dport {{ {} }} counter dnat ip to {}".format(m, tcp_ports, gw),
        "{}meta l4proto tcp counter dnat ip to {}:{}".format(m, gw, INETSIM_DUMMY_PORT),
        "{}udp dport {{ {} }} counter dnat ip to {}".format(m, udp_ports, gw),
        "{}meta l4proto udp counter dnat ip to {}:{}".format(m, gw, INETSIM_DUMMY_PORT),
        "{}ip protocol icmp counter dnat ip to {}".format(m, gw),
    ]


def _verdict(action, rule_id, match):
    tag = 'comment "fw:{}"'.format(rule_id)
    log = 'log prefix "FLAREVM FW {} {} "'.format(rule_id, action)
    m = (match + " ").lstrip()
    if action == "drop":
        return ["{}counter {} drop {}".format(m, log, tag)]
    if action == "reject":
        # marked here, rejected by the forward-hook chain of the helper (see REJECT_MARK)
        return ["{}counter {} ct mark set ct mark and 0xfffff0ff or {} accept {}".format(m, log, REJECT_MARK, tag)]
    if action == "allow":
        return ["{}counter {} accept {}".format(m, log, tag)]
    raise ValueError(action)


def compile_nft(policy, ctx):
    """nft script that atomically replaces the ``fw`` chain of ``table inet flarevm`` and declares the
    per-rule IP sets (``add set`` keeps the elements of sets that already exist)."""
    lines, sets = [], []
    T = "inet flarevm"
    for r in policy["rules"]:
        if r["domains"] and (r["action"] == "allow" or r["strict"]):
            sets.append(_set_name(r["id"]))
    for s in sets:
        lines.append("add set {} {} {{ type ipv4_addr; flags timeout; timeout {}; }}".format(T, s, SET_TIMEOUT))
    lines.append("flush chain {} fw".format(T))
    body = [
        "meta l4proto { tcp, udp } th dport 53 return",            # DNS: always to dnsmasq
        "ip daddr {} return".format(ctx["gw"]),                   # VM -> analyst host: vm_host policy
    ]
    ordered = sorted(policy["rules"], key=lambda r: TIER[r["action"]])   # stable: keeps file order in a tier
    sim_done = False
    for r in ordered:
        if r["action"] in ("simulate", "allow") and not sim_done:
            body += ["ip daddr {} counter log prefix \"FLAREVM FW simrange simulate \" comment \"fw:simrange\"".format(SIM_NET)]
            body += _sim_verdicts("ip daddr {}".format(SIM_NET), ctx)
            sim_done = True
        l4 = _l4(r)
        targets = []
        if not r["to"]:
            targets.append("")
        if r["cidrs"]:
            targets.append("ip daddr {{ {} }}".format(", ".join(r["cidrs"])))
        if r["domains"] and (r["action"] == "allow" or r["strict"]):
            targets.append("ip daddr @{}".format(_set_name(r["id"])))
        for t in targets:
            match = " ".join(x for x in (t, l4) if x)
            if r["action"] == "simulate":
                body.append('{} counter log prefix "FLAREVM FW {} simulate " comment "fw:{}"'.format(
                    match, r["id"], r["id"]).lstrip())
                body += _sim_verdicts(match, ctx)
            else:
                body += _verdict(r["action"], r["id"], match)
    if not sim_done:
        body += ["ip daddr {} counter log prefix \"FLAREVM FW simrange simulate \" comment \"fw:simrange\"".format(SIM_NET)]
        body += _sim_verdicts("ip daddr {}".format(SIM_NET), ctx)
    d = policy["default"]
    if d == "simulate":
        body.append('counter log prefix "FLAREVM FW default simulate " comment "fw:default"')
        body += _sim_verdicts("", ctx)
    else:
        body += _verdict(d, "default", "")
    for b in body:
        lines.append("add rule {} fw {}".format(T, b))
    return "\n".join(lines) + "\n", sets


def _covered(name, higher):
    return any(domain_covers(h, name) for h in higher)


def compile_dnsmasq(policy, ctx):
    """dnsmasq options (one per line, for --conf-file)."""
    up = ctx["upstream_dns"]
    blocked = [d for r in policy["rules"] if TIER[r["action"]] == 0 and not r["ports"] and r["proto"] == "any"
               and not r["strict"] for d in r["domains"]]
    strict = [(r, d) for r in policy["rules"] if r["strict"] for d in r["domains"]]
    simulated = [d for r in policy["rules"] if r["action"] == "simulate" for d in r["domains"]]
    out = ["# generated by fwpolicy.py: do not edit"]
    d = policy["default"]
    if d == "allow":
        out += ["server={}".format(s) for s in up]
    elif d == "simulate":
        out.append("address=/#/{}".format(SIM_IP))
    else:
        out.append("address=/#/")                         # NXDOMAIN for every unlisted name
    for name in blocked:
        out.append("address=/{}/".format(name))           # NXDOMAIN
    for r, name in strict:                                # resolve, but remember the addresses to block
        if not _covered(name, blocked):
            out += ["server=/{}/{}".format(name, s) for s in up]
            out.append("nftset=/{}/4#inet#flarevm#{}".format(name, _set_name(r["id"])))
    for name in simulated:
        if not _covered(name, blocked):
            out.append("address=/{}/{}".format(name, SIM_IP))
    for r in policy["rules"]:
        if r["action"] != "allow":
            continue
        for name in r["domains"]:
            if _covered(name, blocked) or _covered(name, simulated):
                continue                                  # a higher tier already owns this name
            if d != "allow":
                out += ["server=/{}/{}".format(name, s) for s in up]
            out.append("nftset=/{}/4#inet#flarevm#{}".format(name, _set_name(r["id"])))
    return "\n".join(out) + "\n"


def _sname(s):
    return s.replace("\\", "").replace('"', "").replace(";", "")


def compile_suricata(policy, ctx):
    """Suricata rules plus a sid -> rule-id map."""
    rules, sids = [], {}
    n = 0

    def add(text, rule_id):
        nonlocal n
        sid = SID_BASE + n
        n += 1
        sids[str(sid)] = rule_id
        rules.append(text.replace("SID", str(sid)))

    for r in policy["rules"]:
        if TIER[r["action"]] != 0 or not r["domains"] or r["proto"] in ("udp", "icmp"):
            continue
        act = r["action"]
        if r["ports"]:
            ports = "[{}]".format(",".join(str(a) if a == b else "{}:{}".format(a, b) for a, b in r["ports"]))
        else:
            ports = "any"
        for d in r["domains"]:
            for proto, buf in (("tls", "tls.sni"), ("http", "http.host")):
                add('{a} {p} $HOME_NET any -> any {ports} (msg:"FW {rid} {a} {p} {d}"; {buf}; dotprefix; '
                    'content:".{d}"; nocase; endswith; sid:SID; rev:1;)'.format(
                        a=act, p=proto, ports=ports, rid=r["id"], d=_sname(d), buf=buf), r["id"])
    # Default drop/reject: domain-allowed addresses may serve other names (shared CDN). Block TLS/HTTP
    # whose name is not allowed, except towards CIDR-allowed and simulated destinations.
    if policy["default"] in ("drop", "reject"):
        names = [d for r in policy["rules"] if r["action"] in ("allow", "simulate") for d in r["domains"]]
        if any(r["action"] == "allow" and r["domains"] for r in policy["rules"]):
            excl = [SIM_NET] + [c for r in policy["rules"] if r["action"] in ("allow", "simulate") for c in r["cidrs"]]
            dst = "![{}]".format(",".join(excl))
            act = policy["default"]
            for proto, buf in (("tls", "tls.sni"), ("http", "http.host")):
                neg = " ".join('content:!".{}"; nocase; endswith;'.format(_sname(d)) for d in names)
                add('{a} {p} $HOME_NET any -> {dst} any (msg:"FW default {a}: {p} name not allowed"; '
                    '{buf}; dotprefix; {neg} sid:SID; rev:1;)'.format(a=act, p=proto, dst=dst, buf=buf, neg=neg),
                    "default")
                add('{a} {p} $HOME_NET any -> {dst} any (msg:"FW default {a}: {p} without a name"; '
                    '{buf}; absent; sid:SID; rev:1;)'.format(a=act, p=proto, dst=dst, buf=buf), "default")
    return "\n".join(rules) + ("\n" if rules else ""), sids


def compile_policy(policy, ctx):
    nft, sets = compile_nft(policy, ctx)
    sur, sids = compile_suricata(policy, ctx)
    return {"nft": nft, "sets": sets, "dnsmasq": compile_dnsmasq(policy, ctx),
            "suricata": sur, "sids": sids}


def load_policy_file(path, max_bytes=1 << 20):
    with open(path, "rb") as f:
        data = f.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise PolicyError("policy file too large")
    return normalize_policy(json.loads(data.decode("utf-8")))


# ── CLI (run as root by flarevm-egressctl, from a root-owned copy, with python3 -I) ──────────
def _cli(argv):
    import argparse
    ap = argparse.ArgumentParser(prog="fwpolicy.py")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("compile")
    c.add_argument("--policy", required=True)
    c.add_argument("--out", required=True)
    c.add_argument("--gw", required=True)
    c.add_argument("--mitm-port", type=int, required=True)
    c.add_argument("--upstream", default="1.1.1.1 8.8.8.8")
    s = sub.add_parser("suricata-yaml")
    s.add_argument("--src", required=True)
    s.add_argument("--out", required=True)
    s.add_argument("--vm", required=True)
    s.add_argument("--logdir", required=True)
    s.add_argument("--rules", required=True, help="policy rules file")
    s.add_argument("--extra-rules", default="", help="space-separated extra rule files (e.g. ET Open)")
    s.add_argument("--socket", required=True)
    a = ap.parse_args(argv)
    if a.cmd == "compile":
        try:
            pol = load_policy_file(a.policy)
        except (PolicyError, ValueError, OSError) as e:
            print("ERROR: invalid policy: {}".format(e), file=sys.stderr)
            return 2
        up = [x for x in a.upstream.split() if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", x)]
        ctx = {"gw": a.gw, "mitm_port": a.mitm_port, "upstream_dns": up}
        out = compile_policy(pol, ctx)
        os.makedirs(a.out, exist_ok=True)
        for name, key in (("fw.nft", "nft"), ("dnsmasq-policy.conf", "dnsmasq"), ("policy.rules", "suricata")):
            with open(os.path.join(a.out, name), "w") as f:
                f.write(out[key])
        with open(os.path.join(a.out, "applied.json"), "w") as f:
            json.dump({"policy": public_policy(pol), "sets": out["sets"], "sids": out["sids"]}, f, indent=1)
        print("sets=" + " ".join(out["sets"]))
        return 0
    if a.cmd == "suricata-yaml":
        import yaml  # python3-yaml; only this sub-command needs it
        text = open(a.src).read()
        body = text.split("\n", 2)[2] if text.startswith("%YAML") else text
        cfg = yaml.safe_load(body)
        cfg["vars"]["address-groups"]["HOME_NET"] = "[{}]".format(a.vm)
        cfg["vars"]["address-groups"]["EXTERNAL_NET"] = "!$HOME_NET"
        cfg["default-log-dir"] = a.logdir
        cfg["default-rule-path"] = os.path.dirname(a.rules)
        cfg["rule-files"] = [a.rules] + [x for x in a.extra_rules.split() if x]
        cfg["nfq"] = {"mode": "accept"}                      # no fail-open: fail closed
        cfg["unix-command"] = {"enabled": True, "filename": a.socket}
        eve = [o for o in cfg["outputs"] if "eve-log" in o][0]["eve-log"]
        eve["enabled"] = True
        eve["filename"] = "eve.json"
        types = []
        for t in eve["types"]:
            if isinstance(t, dict) and "alert" in t:
                t["alert"]["verdict"] = True
            if t == "stats" or (isinstance(t, dict) and "stats" in t):
                continue
            types.append(t)
        types.append({"drop": {"alerts": True, "flows": "start", "verdict": True}})
        eve["types"] = types
        for o in cfg["outputs"]:
            k = list(o)[0]
            if k != "eve-log" and isinstance(o[k], dict):
                o[k]["enabled"] = False
        with open(a.out, "w") as f:
            f.write("%YAML 1.1\n---\n" + yaml.safe_dump(cfg, sort_keys=False))
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(_cli(sys.argv[1:]))
