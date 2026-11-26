from unittest import mock

import pytest

from solomon.platform.base.capabilities import PrivilegeLevel
from solomon.platform.factory import get_platform_detector
from solomon.platform.windows.detection import WindowsDetector


@mock.patch("platform.release", return_value="10")
@mock.patch("platform.version", return_value="10.0.19041")
@mock.patch("ctypes.windll.shell32.IsUserAnAdmin", return_value=1)
@mock.patch(
    "shutil.which", side_effect=lambda cmd: "fake_path" if cmd in ["powershell", "cmd"] else None
)
def test_windows_detector_admin(mock_which, mock_is_admin, mock_version, mock_release):
    detector = WindowsDetector()
    capabilities = detector.detect()

    assert capabilities.platform == "Windows 10 (Build 10.0.19041)"
    assert capabilities.privilege_level == PrivilegeLevel.ADMINISTRATOR
    assert capabilities.has_capability("windows.powershell") is True
    assert capabilities.has_capability("cross.psutil") is True
    assert capabilities.has_capability("windows.wmic") is False


@mock.patch("platform.release", return_value="10")
@mock.patch("ctypes.windll.shell32.IsUserAnAdmin", return_value=0)
def test_windows_detector_standard_user(mock_is_admin, mock_release):
    detector = WindowsDetector()
    capabilities = detector.detect()
    assert capabilities.privilege_level == PrivilegeLevel.STANDARD_USER


@mock.patch("platform.system", return_value="Linux")
def test_factory_rejects_non_windows(mock_system):
    with pytest.raises(RuntimeError, match="Windows"):
        get_platform_detector()
