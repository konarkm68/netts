"""Which platform are we on? (Windows, Linux, macOS, or Linux under WSL)."""
import os
import platform

SYSTEM = platform.system()
IS_WINDOWS = SYSTEM == "Windows"
IS_MAC = SYSTEM == "Darwin"
IS_LINUX = SYSTEM == "Linux"
IS_WSL = IS_LINUX and "microsoft" in platform.release().lower()
#: Set NETTS_INTEROP=0 to stop NetTS from calling Windows programs (powershell.exe ...) from WSL.
INTEROP = os.environ.get("NETTS_INTEROP", "1").strip().lower() not in ("0", "false", "no", "off")
HAS_WINDOWS_SIDE = IS_WINDOWS or (IS_WSL and INTEROP)  # Windows tools are reachable (natively or via WSL interop)
WSL_DISTRO = os.environ.get("WSL_DISTRO_NAME", "") if IS_WSL else ""
#: How this environment is called in titles and in the "Run on" selector.
LINUX_LABEL = f"WSL ({WSL_DISTRO})" if IS_WSL and WSL_DISTRO else "WSL" if IS_WSL else "Linux" if IS_LINUX else SYSTEM


def win_exe(name: str) -> str:
    """Name of a Windows tool as it must be called from here (WSL needs the .exe suffix)."""
    return f"{name}.exe" if IS_WSL else name
