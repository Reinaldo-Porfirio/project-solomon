from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fixture_runs import outputs

from solomon.cli import main
from solomon.platform.base.capabilities import PrivilegeLevel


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
        patch("webbrowser.open") as browser,
    ):
        yield browser


def test_run_binds_loopback_only_and_hides_access_log(fake_env, tmp_path, capsys):
    seen = {}

    def fake_run(server, sockets):
        seen["address"] = sockets[0].getsockname()
        seen["access_log"] = server.config.access_log

    with patch("uvicorn.Server.run", fake_run):
        code = main(["run", "--no-browser", "--db", str(tmp_path / "h.db")])
    out = capsys.readouterr().out
    assert code == 0
    assert seen["address"][0] == "127.0.0.1"
    assert seen["access_log"] is False
    assert f"http://127.0.0.1:{seen['address'][1]}/?token=" in out
    fake_env.assert_not_called()


def test_run_opens_browser_by_default(fake_env, tmp_path):
    with patch("uvicorn.Server.run", lambda server, sockets: None):
        assert main(["run", "--db", str(tmp_path / "h.db")]) == 0
    assert fake_env.call_args.args[0].startswith("http://127.0.0.1:")


def test_run_rejects_too_short_interval(fake_env, tmp_path, capsys):
    with patch("uvicorn.Server.run", lambda server, sockets: None):
        assert main(["run", "--interval", "1", "--db", str(tmp_path / "h.db")]) == 2
    assert "intervalo mínimo" in capsys.readouterr().err
