from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fixture_runs import outputs
from test_monitor import UP

from solomon.cli import main
from solomon.monitor.hosts import load_hosts
from solomon.platform.base.capabilities import PrivilegeLevel


class FakeProber:
    def ping(self, address, count, timeout_ms):
        return UP


@pytest.fixture
def fake_env():
    caps = SimpleNamespace(
        platform="Windows 11 (teste)", privilege_level=PrivilegeLevel.STANDARD_USER
    )
    data = outputs("OK")
    with (
        patch(
            "solomon.cli.get_platform_detector", return_value=SimpleNamespace(detect=lambda: caps)
        ),
        patch(
            "solomon.platform.windows.powershell_runner.PowerShellRunner.run",
            lambda self, checks: {c.id: data[c.id] for c in checks},
        ),
        patch("solomon.platform.windows.icmp.WindowsIcmpProber", FakeProber),
        patch("solomon.platform.windows.network.default_gateway", return_value="192.168.31.1"),
        patch("webbrowser.open") as browser,
    ):
        yield browser


def args(tmp_path, *extra):
    return ["run", "--db", str(tmp_path / "h.db"), "--hosts", str(tmp_path / "hosts.toml"), *extra]


def test_run_binds_loopback_only_and_hides_access_log(fake_env, tmp_path, capsys):
    seen = {}

    def fake_run(server, sockets):
        seen["address"] = sockets[0].getsockname()
        seen["access_log"] = server.config.access_log

    with patch("uvicorn.Server.run", fake_run):
        code = main(args(tmp_path, "--no-browser"))
    out = capsys.readouterr().out
    assert code == 0
    assert seen["address"][0] == "127.0.0.1"
    assert seen["access_log"] is False
    assert f"http://127.0.0.1:{seen['address'][1]}/?token=" in out
    fake_env.assert_not_called()


def test_first_run_seeds_hosts_with_the_gateway(fake_env, tmp_path, capsys):
    with patch("uvicorn.Server.run", lambda server, sockets: None):
        assert main(args(tmp_path, "--no-browser")) == 0
    hosts = load_hosts(tmp_path / "hosts.toml")
    assert [(h.name, h.address) for h in hosts] == [("Roteador", "192.168.31.1")]
    assert "Roteador (192.168.31.1)" in capsys.readouterr().out


def test_no_monitor_flag(fake_env, tmp_path):
    with patch("uvicorn.Server.run", lambda server, sockets: None):
        assert main(args(tmp_path, "--no-browser", "--no-monitor")) == 0
    assert not (tmp_path / "hosts.toml").exists()


def test_run_opens_browser_by_default(fake_env, tmp_path):
    with patch("uvicorn.Server.run", lambda server, sockets: None):
        assert main(args(tmp_path)) == 0
    assert fake_env.call_args.args[0].startswith("http://127.0.0.1:")


def test_run_rejects_too_short_interval(fake_env, tmp_path, capsys):
    with patch("uvicorn.Server.run", lambda server, sockets: None):
        assert main(args(tmp_path, "--interval", "1")) == 2
    assert "intervalo mínimo" in capsys.readouterr().err
