"""Shared fixtures. ``fake_vm`` replaces the synchronous WinRM seam so every
layer above it (semaphore, breaker, dispatch, handlers) runs for real."""
import asyncio
import os

import pytest

os.environ.setdefault("FLAREVM_HOST", "10.0.0.9")
os.environ.setdefault("FLAREVM_PASSWORD", "test-password")

from flarevm_mcp import config, winrm_client  # noqa: E402


class FakeVM:
    """Records every PowerShell script and answers from a queue or a rule."""

    def __init__(self):
        self.calls = []
        self.queue = []
        self.rule = None          # callable(script) -> (out, err, code)
        self.default = ("", "", 0)

    def respond(self, out="", err="", code=0):
        self.queue.append((out, err, code))
        return self

    def __call__(self, script):
        self.calls.append(script)
        if self.rule is not None:
            r = self.rule(script)
            if r is not None:
                return r
        if self.queue:
            return self.queue.pop(0)
        return self.default

    @property
    def last(self):
        return self.calls[-1]


@pytest.fixture
def fake_vm(monkeypatch):
    vm = FakeVM()
    monkeypatch.setattr(winrm_client, "run_ps", vm)
    winrm_client.breaker.reset()
    monkeypatch.setattr(config, "FLAREVM_HOST", "10.0.0.9")
    monkeypatch.setattr(config, "get_password", lambda: "test-password")
    monkeypatch.setattr(config, "strict_integrity", lambda: False)
    return vm


@pytest.fixture
def run():
    def _run(coro):
        return asyncio.run(coro)
    return _run


# ── egress / firewall: a fake root helper ──────────────────────────────────────
HELPER_STATUS = ("state=up\nvm=10.0.0.9\ngateway=10.0.0.1\nvm_iface=eth1\nout_iface=eth0\nmode=open\n"
          "intercept=on\nhostaccess=closed\ndata={data}\npcap_session={data}/logs/pcap/s1\n"
          "mitm_ui=http://127.0.0.1:8082\nmitm_password_file={data}/mitm/web_password\n"
          "mitm_ca={data}/mitm/none.pem\npolicy_file={data}/policy.json\npolicy_applied={data}/applied.json\n"
          "suricata_eve={data}/logs/suricata/eve.json\n")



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
    from flarevm_mcp import egress, transfer
    real_exec = egress._exec

    async def fake_exec(argv, timeout):
        if argv[0] != "sudo":
            return await real_exec(argv, timeout)  # mergecap/editcap/tshark run for real
        calls.append(argv)
        return 0, HELPER_STATUS.format(data=data), ""

    monkeypatch.setattr(egress, "_exec", fake_exec)
    staged = []

    async def fake_put(local, name):  # run_ps_script stages long scripts over SMB
        staged.append(open(local, encoding="utf-8").read())
    monkeypatch.setattr(transfer, "smb_put", fake_put)
    return {"calls": calls, "data": data, "staged": staged}


