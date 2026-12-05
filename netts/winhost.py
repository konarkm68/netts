"""Windows host data via PowerShell cmdlets that return JSON.

Unlike parsing `ipconfig` / `route print` / `netsh` text, JSON field names do not change with the
Windows display language. Works natively on Windows and from WSL (powershell.exe interop).
"""
import json
import shutil
from typing import Optional

import pandas as pd

from . import proc
from .log import log
from .platform_info import win_exe


def powershell_json(script: str, timeout: float = 40) -> Optional[list]:
    """Run a PowerShell script that ends in `| ConvertTo-Json -Compress`. None on failure."""
    exe = next((p for p in (win_exe("powershell"), "pwsh") if shutil.which(p)), None)
    if exe is None:
        log.warning("PowerShell was not found, so Windows host details are unavailable.")
        return None
    try:
        r = proc.run([exe, "-NoProfile", "-NonInteractive", "-Command", script], timeout)
    except OSError as e:
        log.warning(f"Could not start PowerShell: {e}")
        return None
    text = r.stdout.strip().lstrip("\ufeff")
    if not text:
        return [] if r.returncode == 0 else None
    try:
        data = json.loads(text)
    except ValueError:
        log.info(f"PowerShell returned non-JSON output: {text[:200]}")
        return None
    return [data] if isinstance(data, dict) else data


def _frame(data: Optional[list], columns: dict) -> pd.DataFrame:
    """Build a DataFrame with `columns` = {output name: JSON key}."""
    return pd.DataFrame([{new: d.get(old) for new, old in columns.items()} for d in data or []],
                        columns=list(columns))


def adapters() -> pd.DataFrame:
    """IP configuration per adapter (same column names as the Linux side)."""
    script = (
        "Get-NetIPConfiguration | ForEach-Object { [pscustomobject]@{"
        "Name=$_.InterfaceAlias; Description=$_.InterfaceDescription; "
        "MAC=$_.NetAdapter.LinkLayerAddress; "
        "IPv4=(@($_.IPv4Address.IPAddress) -join '; '); IPv6=(@($_.IPv6Address.IPAddress) -join '; '); "
        "Gateway=(@($_.IPv4DefaultGateway.NextHop) -join '; '); "
        "DNS=(@($_.DNSServer.ServerAddresses) -join '; ')} } | ConvertTo-Json -Compress"
    )
    return _frame(powershell_json(script), {
        "Adapter": "Name", "Description": "Description", "Physical Address": "MAC",
        "IPv4 Address": "IPv4", "IPv6 Address": "IPv6", "Default Gateway": "Gateway",
        "DNS Servers": "DNS"})


def links() -> pd.DataFrame:
    """Adapter status, link speed, type and error counters."""
    script = (
        "$s=@{}; Get-NetAdapterStatistics | ForEach-Object { $s[$_.Name]=$_ }; "
        "Get-NetAdapter | ForEach-Object { [pscustomobject]@{Name=$_.Name; "
        "Description=$_.InterfaceDescription; Status=[string]$_.Status; LinkSpeed=[string]$_.LinkSpeed; "
        "Media=[string]$_.PhysicalMediaType; MAC=$_.MacAddress; MTU=$_.MtuSize; "
        "RxErrors=$s[$_.Name].ReceivedPacketErrors; RxDiscarded=$s[$_.Name].ReceivedDiscardedPackets; "
        "TxErrors=$s[$_.Name].OutboundPacketErrors; TxDiscarded=$s[$_.Name].OutboundDiscardedPackets} } "
        "| ConvertTo-Json -Compress"
    )
    data = powershell_json(script)
    df = _frame(data, {
        "Adapter": "Name", "Description": "Description", "Status": "Status", "Link speed": "LinkSpeed",
        "Media": "Media", "MTU": "MTU", "MAC": "MAC", "RX errors": "RxErrors", "RX discarded": "RxDiscarded",
        "TX errors": "TxErrors", "TX discarded": "TxDiscarded"})
    if df.empty:
        return df
    df.insert(2, "Type", df["Media"].map(
        lambda m: "Wi-Fi" if "802.11" in str(m) else "Ethernet" if "802.3" in str(m) else "Virtual / other"))
    return df.drop(columns=["Media"])


def routes() -> pd.DataFrame:
    script = (
        "Get-NetRoute | ForEach-Object { [pscustomobject]@{Destination=$_.DestinationPrefix; "
        "Gateway=$_.NextHop; Interface=$_.InterfaceAlias; Metric=($_.RouteMetric + $_.InterfaceMetric)} } "
        "| ConvertTo-Json -Compress"
    )
    df = _frame(powershell_json(script), {"Destination": "Destination", "Gateway": "Gateway",
                                          "Interface": "Interface", "Metric": "Metric"})
    if not df.empty:
        df.insert(0, "Family", df["Destination"].map(lambda d: "IPv6" if ":" in str(d) else "IPv4"))
    return df


def neighbors() -> pd.DataFrame:
    script = (
        "Get-NetNeighbor | ForEach-Object { [pscustomobject]@{IP=$_.IPAddress; MAC=$_.LinkLayerAddress; "
        "Interface=$_.InterfaceAlias; State=[string]$_.State} } | ConvertTo-Json -Compress"
    )
    return _frame(powershell_json(script), {"IP": "IP", "MAC": "MAC", "Interface": "Interface", "State": "State"})


def firewall_profiles() -> pd.DataFrame:
    script = (
        "Get-NetFirewallProfile | ForEach-Object { [pscustomobject]@{Profile=$_.Name; "
        "Enabled=[string]$_.Enabled; Inbound=[string]$_.DefaultInboundAction; "
        "Outbound=[string]$_.DefaultOutboundAction} } | ConvertTo-Json -Compress"
    )
    return _frame(powershell_json(script), {"Profile": "Profile", "Enabled": "Enabled",
                                            "Default inbound": "Inbound", "Default outbound": "Outbound"})


def listening() -> pd.DataFrame:
    script = (
        "$p=@{}; Get-Process | ForEach-Object { $p[[int]$_.Id]=$_.ProcessName }; "
        "$t=Get-NetTCPConnection -State Listen | ForEach-Object { [pscustomobject]@{Protocol='TCP'; "
        "Address=$_.LocalAddress; Port=$_.LocalPort; Process=$p[[int]$_.OwningProcess]} }; "
        "$u=Get-NetUDPEndpoint | ForEach-Object { [pscustomobject]@{Protocol='UDP'; "
        "Address=$_.LocalAddress; Port=$_.LocalPort; Process=$p[[int]$_.OwningProcess]} }; "
        "@($t)+@($u) | ConvertTo-Json -Compress"
    )
    return _frame(powershell_json(script, 60), {"Protocol": "Protocol", "Address": "Address",
                                                "Port": "Port", "Process": "Process"})


def dhcp() -> pd.DataFrame:
    script = (
        "Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=true' | ForEach-Object { "
        "[pscustomobject]@{Adapter=$_.Description; DHCP=[string]$_.DHCPEnabled; Server=$_.DHCPServer; "
        "Obtained=[string]$_.DHCPLeaseObtained; Expires=[string]$_.DHCPLeaseExpires} } | ConvertTo-Json -Compress"
    )
    return _frame(powershell_json(script), {"Adapter": "Adapter", "DHCP enabled": "DHCP",
                                            "DHCP server": "Server", "Lease obtained": "Obtained",
                                            "Lease expires": "Expires"})


def proxy_settings() -> dict:
    script = (
        "Get-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings' | "
        "Select-Object ProxyEnable,ProxyServer,AutoConfigURL | ConvertTo-Json -Compress"
    )
    data = powershell_json(script)
    return data[0] if data else {}
