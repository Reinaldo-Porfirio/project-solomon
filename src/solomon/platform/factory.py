import platform

from .base.detection import PlatformDetector


def get_platform_detector() -> PlatformDetector:
    """
    Factory function to return the correct platform detector for the current host OS.
    """
    os_name = platform.system().lower()

    if os_name == "windows":
        from .windows.detection import WindowsDetector

        return WindowsDetector()

    raise RuntimeError(
        "Solomon 0.3 supports Windows 10/11 only; Linux support was archived in v0.2-pentest."
    )
