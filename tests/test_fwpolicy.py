"""Firewall policy: validation, tier precedence, decisions and the compiled nft / dnsmasq / Suricata output."""
import json

import pytest

import flarevm_mcp.tools  # noqa: F401
from flarevm_mcp import fwpolicy as fp
from flarevm_mcp import registry as r

CTX = {"gw": "192.168.167.50", "mitm_port": 18080, "upstream_dns": ["1.1.1.1"]}


def pol(default="drop", *rules):
    return fp.normalize_policy({"default": default, "rules": list(rules)})


# ── validation ───────────────────────────────────────────────────────────────
def test_normalises_to_and_ports():
    p = pol("drop", {"id": "C2", "action": "allow", "to": ["Evil.Example.COM.", "8.8.8.8/24"],
                     "proto": "tcp", "ports": [443, "8000-8100"]})
    rule = p["rules"][0]
    assert rule["id"] == "c2" and rule["domains"] == ["evil.example.com"] and rule["cidrs"] == ["8.8.8.0/24"]
    assert rule["ports"] == [[443, 443], [8000, 8100]]
    assert fp.public_rule(rule)["ports"] == ["443", "8000-8100"]


@pytest.mark.parametrize("rule,msg", [
    ({"id": "x", "action": "allow", "to": ["10.1.2.3"]}, "baseline always drops"),
    ({"id": "x", "action": "allow", "to": ["192.168.0.0/16"]}, "baseline always drops"),
    ({"id": "x", "action": "allow", "to": ["198.18.5.5"]}, "reserved for simulated"),
    ({"id": "x", "action": "allow", "to": ["*.evil.com"]}, "no wildcards"),
    ({"id": "x", "action": "allow", "to": ["a..com"]}, "not a valid domain"),
    ({"id": "x", "action": "allow", "to": ["localhost"]}, "at least two labels"),
    ({"id": "x", "action": "allow", "to": ["::1"]}, "only IPv4"),
    ({"id": "x", "action": "allow", "ports": [443]}, "ports need proto tcp or udp"),
    ({"id": "x", "action": "allow", "proto": "tcp", "ports": ["70000"]}, "bad port"),
    ({"id": "x", "action": "allow", "proto": "tcp", "ports": ["443; drop"]}, "bad port"),
    ({"id": "x", "action": "simulate", "to": ["a.com"], "proto": "tcp", "ports": [25]}, "cannot be narrowed"),
    ({"id": "x", "action": "allow", "to": ["a.com"], "strict": True}, "strict only applies"),
    ({"id": "X Y", "action": "allow"}, "id must match"),
    ({"id": "x", "action": "accept"}, "action must be one of"),
    ({"id": "x", "action": "allow", "via": "x"}, "unknown field"),
])
def test_rejects_bad_rules(rule, msg):
    with pytest.raises(fp.PolicyError, match=msg):
        fp.normalize_rule(rule)


def test_duplicate_ids_and_bad_default():
    with pytest.raises(fp.PolicyError, match="duplicate"):
        pol("drop", {"id": "a", "action": "drop"}, {"id": "a", "action": "allow"})
    with pytest.raises(fp.PolicyError, match="default"):
        fp.normalize_policy({"default": "accept"})


# ── decisions: tiers, not order ──────────────────────────────────────────────
def test_block_beats_allow_regardless_of_order():
    p = pol("allow", {"id": "ok", "action": "allow", "to": ["example.com"]},
            {"id": "no", "action": "drop", "to": ["bad.example.com"]})
    assert fp.decide(p, name="bad.example.com")["rule"] == "no"
    assert fp.decide(p, name="www.example.com")["rule"] == "ok"
    assert fp.decide(p, name="example.org")["action"] == "allow" and fp.decide(p, name="example.org")["rule"] is None


def test_simulate_beats_allow_and_sim_range():
    p = pol("drop", {"id": "a", "action": "allow", "to": ["example.com"]},
            {"id": "s", "action": "simulate", "to": ["cdn.example.com"]})
    assert fp.decide(p, name="x.cdn.example.com")["action"] == "simulate"
    assert fp.decide(p, ip="198.18.0.1")["action"] == "simulate"


def test_ports_and_proto_narrow_match():
    p = pol("drop", {"id": "web", "action": "allow", "to": ["1.2.3.4"], "proto": "tcp", "ports": [443]})
    assert fp.decide(p, ip="1.2.3.4", proto="tcp", port=443)["action"] == "allow"
    assert fp.decide(p, ip="1.2.3.4", proto="tcp", port=80)["action"] == "drop"
    assert fp.decide(p, ip="1.2.3.4", proto="udp", port=443)["action"] == "drop"


def test_domain_suffix_is_label_aligned():
    p = pol("drop", {"id": "a", "action": "allow", "to": ["example.com"]})
    assert fp.decide(p, name="notexample.com")["action"] == "drop"
    assert fp.decide(p, name="example.com.evil.org")["action"] == "drop"


# ── compiled nftables ────────────────────────────────────────────────────────
def test_nft_tiers_in_order_and_sets():
    p = pol("drop",
            {"id": "ok", "action": "allow", "to": ["example.com", "9.9.9.9"]},
            {"id": "sim", "action": "simulate", "to": ["5.5.5.0/24"]},
            {"id": "bad", "action": "reject", "to": ["6.6.6.6"], "proto": "tcp", "ports": [443]},
            {"id": "strictbad", "action": "drop", "to": ["evil.org"], "strict": True})
    nft, sets = fp.compile_nft(p, CTX)
    assert sets == ["fwd_ok", "fwd_strictbad"]
    lines = nft.splitlines()
    assert lines[0].startswith("add set inet flarevm fwd_ok { type ipv4_addr; flags timeout; timeout 24h; }")
    rules = [ln for ln in lines if ln.startswith("add rule inet flarevm fw ")]
    idx = {k: next(i for i, ln in enumerate(rules) if k in ln) for k in
           ('fw:bad"', 'fw:strictbad"', "fw:simrange", 'fw:sim"', 'fw:ok"', 'fw:default"')}
    assert idx['fw:bad"'] < idx['fw:strictbad"'] < idx["fw:simrange"] < idx['fw:sim"'] < idx['fw:ok"'] < idx['fw:default"']
    assert rules[0].endswith("th dport 53 return") and rules[1].endswith("ip daddr 192.168.167.50 return")
    text = "\n".join(rules)
    assert ('ip daddr { 6.6.6.6 } tcp dport { 443 } counter log prefix "FLAREVM FW bad reject " '
            'ct mark set ct mark and 0xfffff0ff or 0x00000500 accept comment "fw:bad"') in text
    assert "reject with" not in text                 # the actual reject happens in the forward hook
    assert "ip daddr @fwd_strictbad counter" in text and "ip daddr @fwd_ok counter" in text
    assert "ip daddr { 5.5.5.0/24 } tcp dport { 80, 443 } counter redirect to :18080" in text
    assert text.rstrip().endswith('drop comment "fw:default"')


def test_nft_domain_block_without_strict_has_no_address_rule():
    p = pol("allow", {"id": "nope", "action": "drop", "to": ["evil.org"]})
    nft, sets = fp.compile_nft(p, CTX)
    assert sets == [] and "fw:nope" not in nft


def test_nft_default_simulate_and_allow():
    nft, _ = fp.compile_nft(pol("simulate"), CTX)
    assert 'log prefix "FLAREVM FW default simulate "' in nft and "counter dnat ip to 192.168.167.50:1" in nft
    nft, _ = fp.compile_nft(pol("allow"), CTX)
    assert nft.rstrip().endswith('accept comment "fw:default"')


# ── compiled dnsmasq ─────────────────────────────────────────────────────────
def test_dnsmasq_default_drop_only_resolves_listed_names():
    p = pol("drop", {"id": "ok", "action": "allow", "to": ["example.com"]},
            {"id": "s", "action": "simulate", "to": ["c2.test.org"]},
            {"id": "b", "action": "drop", "to": ["bad.example.com"]})
    conf = fp.compile_dnsmasq(p, CTX).splitlines()
    assert "address=/#/" in conf and "server=1.1.1.1" not in conf
    assert "address=/bad.example.com/" in conf and "address=/c2.test.org/198.18.0.1" in conf
    assert "server=/example.com/1.1.1.1" in conf and "nftset=/example.com/4#inet#flarevm#fwd_ok" in conf


def test_dnsmasq_higher_tier_owns_nested_names():
    p = pol("drop", {"id": "b", "action": "drop", "to": ["example.com"]},
            {"id": "ok", "action": "allow", "to": ["www.example.com"]})
    conf = fp.compile_dnsmasq(p, CTX)
    assert "www.example.com" not in conf            # block on the parent wins: never resolved


def test_dnsmasq_default_allow_and_simulate():
    assert "server=1.1.1.1" in fp.compile_dnsmasq(pol("allow"), CTX)
    assert "address=/#/198.18.0.1" in fp.compile_dnsmasq(pol("simulate"), CTX)


def test_dnsmasq_port_scoped_block_does_not_sinkhole():
    p = pol("allow", {"id": "b", "action": "drop", "to": ["evil.org"], "proto": "tcp", "ports": [443]})
    assert "evil.org" not in fp.compile_dnsmasq(p, CTX)


# ── compiled Suricata ────────────────────────────────────────────────────────
def test_suricata_block_rules_and_sids():
    p = pol("allow", {"id": "b", "action": "reject", "to": ["evil.org"], "proto": "tcp", "ports": [443, "8000-8100"]})
    rules, sids = fp.compile_suricata(p, CTX)
    lines = rules.splitlines()
    assert len(lines) == 2 and set(sids.values()) == {"b"}
    assert lines[0].startswith("reject tls $HOME_NET any -> any [443,8000:8100] (")
    assert 'tls.sni; dotprefix; content:".evil.org"; nocase; endswith;' in lines[0]
    assert "http.host; dotprefix;" in lines[1] and "sid:{};".format(fp.SID_BASE + 1) in lines[1]


def test_suricata_default_drop_catch_all_excludes_allowed():
    p = pol("drop", {"id": "ok", "action": "allow", "to": ["example.com", "9.9.9.9"]},
            {"id": "s", "action": "simulate", "to": ["c2.test.org"]})
    rules, sids = fp.compile_suricata(p, CTX)
    assert set(sids.values()) == {"default"} and len(rules.splitlines()) == 4
    first = rules.splitlines()[0]
    assert "-> ![198.18.0.0/15,9.9.9.9] any" in first
    assert 'content:!".example.com"; nocase; endswith; content:!".c2.test.org"; nocase; endswith;' in first
    assert "tls.sni; absent;" in rules


def test_suricata_no_catch_all_without_domain_allows():
    rules, _ = fp.compile_suricata(pol("drop", {"id": "ok", "action": "allow", "to": ["9.9.9.9"]}), CTX)
    assert rules == ""


def test_cli_compile_writes_all_outputs(tmp_path):
    src = tmp_path / "policy.json"
    src.write_text(json.dumps({"default": "drop", "rules": [{"id": "ok", "action": "allow", "to": ["example.com"]}]}))
    out = tmp_path / "out"
    assert fp._cli(["compile", "--policy", str(src), "--out", str(out), "--gw", "192.168.167.50",
                    "--mitm-port", "18080", "--upstream", "1.1.1.1 bogus 8.8.8.8"]) == 0
    assert {p.name for p in out.iterdir()} == {"fw.nft", "dnsmasq-policy.conf", "policy.rules", "applied.json"}
    assert "server=/example.com/8.8.8.8" in (out / "dnsmasq-policy.conf").read_text()
    assert "bogus" not in (out / "dnsmasq-policy.conf").read_text()
    applied = json.loads((out / "applied.json").read_text())
    assert applied["sets"] == ["fwd_ok"] and applied["policy"]["rules"][0]["to"] == ["example.com"]


def test_cli_compile_rejects_invalid_policy(tmp_path, capsys):
    src = tmp_path / "policy.json"
    src.write_text(json.dumps({"default": "drop", "rules": [{"id": "x", "action": "allow", "to": ["10.0.0.1"]}]}))
    assert fp._cli(["compile", "--policy", str(src), "--out", str(tmp_path / "o"), "--gw", "1.2.3.4",
                    "--mitm-port", "1"]) == 2
    assert "baseline always drops" in capsys.readouterr().err and not (tmp_path / "o").exists()


# ── tools ────────────────────────────────────────────────────────────────────
@pytest.fixture
def fw_helper(helper):
    return helper


def call(run, name, args):
    return run(r.dispatch(name, args))


def test_fw_rule_add_stores_and_applies(fw_helper, fake_vm, run):
    res = call(run, "fw_rule", {"op": "add", "action": "allow", "to": ["Example.com"], "id": "web"})
    assert res["applied"].startswith("loaded atomically") and res["vm_dns_cache"] == "cleared"
    stored = json.loads((fw_helper["data"] / "policy.json").read_text())
    assert stored["rules"] == [{"id": "web", "action": "allow", "to": ["example.com"], "proto": "any"}]
    assert ["policy", "apply"] in [c[3:] for c in fw_helper["calls"]]
    assert "Clear-DnsClientCache" in fake_vm.last
    with pytest.raises(r.ToolError, match="exists"):
        call(run, "fw_rule", {"op": "add", "action": "drop", "id": "web"})


def test_fw_rule_invalid_is_rejected_before_writing(fw_helper, run):
    with pytest.raises(r.ToolError, match="baseline always drops"):
        call(run, "fw_rule", {"op": "add", "action": "allow", "to": ["10.0.0.0/8"]})
    assert not (fw_helper["data"] / "policy.json").exists()


def test_fw_rule_auto_id_replace_remove_and_test(fw_helper, fake_vm, run):
    call(run, "fw_rule", {"op": "add", "action": "simulate", "to": ["c2.test.org"]})
    call(run, "fw_default", {"value": "allow"})
    d = call(run, "fw_test", {"name": "x.c2.test.org"})
    assert d["action"] == "simulate" and d["rule"] == "r1" and "198.18.0.1" in d["enforced_by"]
    call(run, "fw_rule", {"op": "replace", "id": "r1", "action": "drop", "to": ["c2.test.org"]})
    assert call(run, "fw_test", {"name": "c2.test.org"})["action"] == "drop"
    call(run, "fw_rule", {"op": "remove", "id": "r1"})
    got = call(run, "fw_policy", {"action": "get"})
    assert got["policy"] == {"version": 1, "default": "allow", "rules": []}


def test_fw_policy_reset_and_hits(fw_helper, fake_vm, run, monkeypatch):
    call(run, "fw_policy", {"action": "set", "policy": {"default": "simulate", "rules": []}})
    assert call(run, "fw_policy", {"action": "reset"})["policy"]["default"] == "drop"
    from flarevm_mcp import egress
    real = egress.ctl

    async def ctl(*args):
        if args == ("hits",):
            return {"hit_default": "7", "hit_ok": "2", "_raw": ""}
        return await real(*args)
    monkeypatch.setattr(egress, "ctl", ctl)
    logs = fw_helper["data"] / "logs"
    (logs / "http.jsonl").write_text(json.dumps({"event": "simulated", "rule": "s"}) + "\n")
    h = call(run, "fw_hits", {})
    assert h["connections"] == {"default": 7, "ok": 2} and h["proxy"] == {"s simulated": 1}
