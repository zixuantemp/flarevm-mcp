"""Controlled egress: argument validation, helper invocation, VM setup/revert, pcap export."""
import datetime as dt
import os
import shutil
import struct

import pytest

import flarevm_mcp.tools  # noqa: F401
from flarevm_mcp import config, egress
from flarevm_mcp import registry as r
from flarevm_mcp import transfer
from flarevm_mcp.tools import egress as egress_tools

STATUS = ("state=up\nvm=10.0.0.9\ngateway=10.0.0.1\nvm_iface=eth1\nout_iface=eth0\nmode=open\n"
          "intercept=on\nhostaccess=closed\ndata={data}\npcap_session={data}/logs/pcap/s1\n"
          "mitm_ui=http://127.0.0.1:8082\nmitm_password_file={data}/mitm/web_password\n"
          "mitm_ca={data}/mitm/none.pem\n")


def call(run, name, args):
    return run(r.dispatch(name, args))


@pytest.fixture
def helper(monkeypatch, tmp_path):
    """Replace the subprocess seam; records argv, answers like the root helper."""
    ctl = tmp_path / "flarevm-egressctl"
    ctl.write_text("#!/bin/sh\n")
    data = tmp_path / "egress"
    (data / "logs" / "pcap" / "s1").mkdir(parents=True)
    monkeypatch.setattr(config, "EGRESS_CTL", str(ctl))
    monkeypatch.setattr(config, "EGRESS_SUDO", True)
    monkeypatch.setattr(config, "ALLOWED_DOWNLOAD_ROOTS", [str(tmp_path)])
    calls = []
    real_exec = egress._exec

    async def fake_exec(argv, timeout):
        if argv[0] != "sudo":
            return await real_exec(argv, timeout)  # mergecap/editcap/tshark run for real
        calls.append(argv)
        return 0, STATUS.format(data=data), ""

    monkeypatch.setattr(egress, "_exec", fake_exec)
    staged = []

    async def fake_put(local, name):  # run_ps_script stages long scripts over SMB
        staged.append(open(local, encoding="utf-8").read())
    monkeypatch.setattr(transfer, "smb_put", fake_put)
    return {"calls": calls, "data": data, "staged": staged}


@pytest.mark.parametrize("action,value,expected", [
    ("block", "1.2.3.4", ["block", "1.2.3.4"]),
    ("allow", "8.8.8.0/24", ["allow", "8.8.8.0/24"]),
    ("block", "8.8.8.8/24", ["block", "8.8.8.0/24"]),
    ("blockdomain", "Evil.Example.COM.", ["blockdomain", "evil.example.com"]),
    ("mode", "cut", ["mode", "cut"]),
    ("intercept", "off", ["intercept", "off"]),
])
def test_rule_args_normalise(action, value, expected):
    assert egress.rule_args(action, value) == expected


@pytest.mark.parametrize("action,value", [
    ("block", "1.2.3.4; rm -rf /"), ("block", "::1"), ("block", "1.2.3.4 5.6.7.8"),
    ("blockdomain", "a.com; reboot"), ("blockdomain", "a..com"), ("blockdomain", "-x"),
    ("mode", "open;"), ("intercept", "yes"), ("hostaccess", "all"), ("flush", "x"), ("block", ""),
])
def test_rule_args_reject(action, value):
    with pytest.raises(r.ToolError):
        egress.rule_args(action, value)


def test_rule_runs_helper_via_sudo_argv(helper, run):
    call(run, "egress_rule", {"action": "blockdomain", "value": "bad.example"})
    argv = helper["calls"][-1]
    assert argv[:3] == ["sudo", "-n", config.EGRESS_CTL] and argv[3:] == ["blockdomain", "bad.example"]


def test_helper_missing_is_clear_error(monkeypatch, run):
    monkeypatch.setattr(config, "EGRESS_CTL", "/nonexistent/flarevm-egressctl")
    with pytest.raises(r.ToolError, match="install-egress.sh"):
        call(run, "egress_status", {})


def test_start_configures_vm_and_records_marker(helper, fake_vm, run):
    fake_vm.default = ("Route: default via 10.0.0.1 added (ActiveStore)\nDNS:  -> 10.0.0.1\n", "", 0)
    res = call(run, "egress_start", {"mode": "allowlist", "intercept": False})
    assert helper["calls"][0][3:] == ["up", "allowlist", "off"]
    script = "\n".join(helper["staged"])
    assert egress_tools.MARKER in script and "$gw = '10.0.0.1'" in script
    assert res["host"]["mode"] == "open" and "Route: default via 10.0.0.1 added (ActiveStore)" in res["vm"]


def test_start_rolls_back_when_vm_setup_fails(helper, fake_vm, run):
    fake_vm.default = ("EGRESS_ERR: FakeNet is active on the VM - run fakenet_stop first\n", "", 0)
    with pytest.raises(r.ToolError, match="brought down"):
        call(run, "egress_start", {"intercept": False})
    assert [c[3] for c in helper["calls"]] == ["up", "down"]


def test_setup_script_quotes_values():
    s = egress_tools.vm_setup_script("10.0.0.9", "10.0.0.1", "QUJD", "AB" * 20)
    assert "$gw = '10.0.0.1'" in s and "$vmip = '10.0.0.9'" in s and "FromBase64String('QUJD')" in s
    assert "PolicyStore ActiveStore" in s and "-p " not in s  # never a persistent route


def test_stop_closes_host_even_if_vm_unreachable(helper, monkeypatch, run):
    async def boom(*a, **k):
        raise RuntimeError("WinRM down")
    monkeypatch.setattr(egress_tools, "run_ps_script", boom)
    res = call(run, "egress_stop", {})
    assert helper["calls"][0][3] == "down" and "VM revert failed" in res["vm"][0]


def test_logs_tail_and_filter(helper, run):
    log = helper["data"] / "logs" / "conn.log"
    log.write_text("".join("FLAREVM NEW DST=1.1.1.{} \n".format(i) for i in range(10)) + "FLAREVM DROP private DST=10.0.0.5\n")
    res = call(run, "egress_logs", {"source": "conn", "lines": 3, "contains": "drop"})
    assert "DST=10.0.0.5" in res[0].text and "1.1.1.9" not in res[0].text
    assert egress.log_counts(str(helper["data"]))["drops"] == 1


def _write_pcap(path, stamps):
    """Minimal classic pcap with one 60-byte Ethernet/IPv4 frame per timestamp."""
    frame = bytes(12) + b"\x08\x00" + bytes.fromhex("4500002e000040004011") + bytes(2) + \
        bytes([10, 0, 0, 9, 1, 1, 1, 1]) + bytes(26)
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for t in stamps:
            f.write(struct.pack("<IIII", int(t), 0, len(frame), len(frame)) + frame)


@pytest.mark.skipif(not shutil.which("mergecap") or not shutil.which("editcap"), reason="wireshark CLI tools missing")
def test_export_pcap_time_window(helper, run):
    t0 = 1_800_000_000
    sess = helper["data"] / "logs" / "pcap" / "s1"
    _write_pcap(sess / "flarevm.pcap00", [t0, t0 + 60, t0 + 120])
    start = dt.datetime.fromtimestamp(t0 + 30).astimezone().isoformat()
    os.utime(sess / "flarevm.pcap00", (t0 + 120, t0 + 120))
    res = call(run, "egress_export_pcap", {"start": start, "name": "case1", "decrypt_tls": False})
    assert res["path"].endswith("exports/case1.pcapng") and os.path.isfile(res["path"])
    assert res["number_of_packets"] == "2" and res["source_files"] == 1 and len(res["sha256"]) == 64
    assert oct(os.stat(res["path"]).st_mode)[-3:] == "600"


def test_export_rejects_bad_name_and_range(helper, run):
    with pytest.raises(r.ToolError):
        call(run, "egress_export_pcap", {"name": "../../etc/x", "decrypt_tls": False})
    with pytest.raises(r.ToolError, match="after start"):
        call(run, "egress_export_pcap", {"start": "2026-01-02T00:00:00", "end": "2026-01-01T00:00:00"})
    with pytest.raises(r.ToolError, match="not both"):
        call(run, "egress_export_pcap", {"since_minutes": 5, "start": "2026-01-01T00:00:00"})
