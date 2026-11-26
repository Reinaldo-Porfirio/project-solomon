import json
from unittest.mock import patch

from solomon.diagnostics.status import CollectionStatus
from solomon.platform.windows.providers import WindowsFirewallProvider, WindowsServiceProvider


@patch("solomon.platform.windows.providers.SafeSubprocess.run")
def test_windows_service_provider_success(mock_run):
    mock_run.return_value.success = True
    mock_run.return_value.stdout = json.dumps(
        [{"Name": "WinDefend", "State": "Running"}, {"Name": "wuauserv", "State": "Stopped"}]
    )

    provider = WindowsServiceProvider()
    status, services, method = provider.get_services()

    assert status == CollectionStatus.SUCCESS
    assert len(services) == 2
    assert services[0]["Name"] == "WinDefend"
    assert method == "PowerShell/CIM"


@patch("solomon.platform.windows.providers.SafeSubprocess.run")
def test_windows_firewall_insufficient_privileges(mock_run):
    mock_run.return_value.success = False
    mock_run.return_value.stderr = "Access denied"

    provider = WindowsFirewallProvider()
    status, state, _ = provider.get_firewall_state()

    assert status == CollectionStatus.INSUFFICIENT_PRIVILEGES
