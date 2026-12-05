r"""Diagnostics that run ON the Windows host while NetTS itself runs inside WSL.

WSL can start Windows programs (interop): `ping.exe`, `tracert.exe` and `powershell.exe`. Every function here
mirrors one in diagnostics.py / netinfo.py / checks.py and returns the same columns, so the UI can show the
Linux (WSL) result and the Windows result side by side. A WSL guest and its Windows host often behave
differently (VPN, firewall, proxy, DNS), which is exactly why both views are worth having.

PowerShell scripts are plain Windows PowerShell 5.1 code (no modules), passed as one command line, and only
ever contain validated host names (letters, digits, `.`, `-`, `_`, `:`), never free text.
"""
import re
import shutil
import time
from datetime import datetime
from typing import Optional

import pandas as pd

from . import config, netinfo, parsers, proc, winhost
from .config import COMMON_TCP_PORTS
from .diagnostics import RESOLVERS, _rdns, default_gateway, is_ipv6, validate_host  # noqa: F401 (default_gateway is used by cli --doctor)
from .intel import ip_info
from .log import log
from .platform_info import HAS_WINDOWS_SIDE, win_exe

WINDOWS_LABEL = "Windows host"
_URL_RE = re.compile(r"^(https?)://([A-Za-z0-9._:\-]+)(/[A-Za-z0-9._~%/\-]*)?$")


def available() -> bool:
    """True when Windows programs can be started from here (WSL interop is on and PowerShell is found)."""
    return bool(HAS_WINDOWS_SIDE and shutil.which(win_exe("powershell")))


def _script(text: str, **tokens) -> str:
    """Fill __TOKENS__ and fold the script into one line (statements end with ';' or a closing brace)."""
    for key, value in tokens.items():
        text = text.replace(f"__{key}__", str(value))
    return " ".join(line.strip() for line in text.strip().splitlines())


def _ps(text: str, timeout: float = 40, **tokens) -> Optional[list]:
    return winhost.powershell_json(_script(text, **tokens), timeout)


def _first(data: Optional[list]) -> dict:
    return (data or [{}])[0] or {}


def _unmap(addr):
    """'::ffff:1.2.3.4' (an IPv4 address seen through a dual-stack socket) -> '1.2.3.4'."""
    if isinstance(addr, str) and addr.lower().startswith("::ffff:") and "." in addr:
        return addr[7:]
    return addr


def _now() -> str:
    return datetime.now().isoformat(sep=" ")


# ---- ping / traceroute / MTU (ping.exe, tracert.exe) -----------------
def _ping_args(host: str, *extra: str, timeout: float = 2) -> list:
    return [win_exe("ping"), *(["-6"] if is_ipv6(host) else []), "-n", "1", "-w", str(int(timeout * 1000)),
            *extra, host]


def ping_once(host: str, timeout: float = 2, cancellable: bool = True) -> Optional[float]:
    host = validate_host(host)
    try:
        return parsers.parse_ping(proc.run(_ping_args(host, timeout=timeout), timeout + 4, cancellable).stdout)
    except OSError:
        return None


def ping(host: str, attempts: int = 4) -> pd.DataFrame:
    host = validate_host(host)
    rows, ip = [], host if re.fullmatch(r"[0-9a-fA-F:.]+", host) else None
    for n in range(1, attempts + 1):
        if proc.CANCEL.is_set():
            break
        try:
            out = proc.run(_ping_args(host), 8).stdout
        except OSError:
            log.warning("ping.exe could not be started from WSL (is the Windows PATH available in WSL?).")
            break
        if ip is None and (m := re.search(r"\[([0-9a-fA-F:.]+)\]", out)):
            ip = m[1]
        rows.append({"FQDN/IP": host, "IP": ip, "Attempt #": n, "datetimestamp": _now(),
                     "RTT (ms)": parsers.parse_ping(out)})
    return pd.DataFrame(rows)


def traceroute(host: str) -> pd.DataFrame:
    host = validate_host(host)
    cmd = [win_exe("tracert"), *(["-6"] if is_ipv6(host) else []), "-d", "-h", "25", "-w", "2000", host]
    try:
        return parsers.parse_tracert(datetime.now(), proc.run(cmd, 240).stdout, rdns=_rdns)
    except OSError as e:
        log.warning(f"tracert.exe could not be started from WSL: {e}")
        return pd.DataFrame()


def _df_ping(host: str, size: int, timeout: int = 2) -> Optional[bool]:
    if is_ipv6(host):
        return None  # Windows ping -f is IPv4 only
    try:
        out = proc.run(_ping_args(host, "-f", "-l", str(size), timeout=timeout), timeout + 4).stdout
    except OSError:
        return False
    return parsers.parse_ping(out) is not None


def ping_quality(host: str, count: int = 20) -> pd.DataFrame:
    return netinfo.ping_quality(host, count, pinger=ping_once)


def path_mtu(host: str) -> pd.DataFrame:
    return netinfo.path_mtu(host, df_ping=_df_ping)


# ---- TCP / ports / TLS / HTTP (PowerShell + .NET) --------------------
_TCP = r"""
$r = [ordered]@{Addr=$null; Ok=$false; Ms=$null; Err=''};
try {
  $sw = [Diagnostics.Stopwatch]::StartNew(); $c = New-Object Net.Sockets.TcpClient;
  $t = $c.ConnectAsync('__HOST__', __PORT__);
  if ($t.Wait(4000) -and $c.Connected) {
    $r.Ok = $true; $r.Ms = [math]::Round($sw.Elapsed.TotalMilliseconds, 3);
    $r.Addr = $c.Client.RemoteEndPoint.Address.ToString()
  } else { $r.Err = 'timed out' }
} catch { $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }; $r.Err = $e.Message };
$r | ConvertTo-Json -Compress
"""


def tcp_test(host: str, port: int) -> pd.DataFrame:
    host, port = validate_host(host), int(port)
    if not 1 <= port <= 65535:
        raise ValueError("Port must be between 1 and 65535")
    d = _first(_ps(_TCP, 30, HOST=host, PORT=port))
    return pd.DataFrame([{
        "datetimestamp": _now(), "ComputerName": host, "RemoteAddress": _unmap(d.get("Addr")), "RemotePort": port,
        "TcpTestSucceeded": bool(d.get("Ok")), "LatencyMs": d.get("Ms"),
        "Error": d.get("Err") or ("" if d else "PowerShell returned no result")}])


_PORTS = r"""
$ports = @(__PORTS__); $jobs = @();
foreach ($p in $ports) { $c = New-Object Net.Sockets.TcpClient;
  $jobs += [pscustomobject]@{P=$p; C=$c; T=$c.ConnectAsync('__HOST__', $p); Ms=$null} };
$sw = [Diagnostics.Stopwatch]::StartNew();
while ($sw.ElapsedMilliseconds -lt __WAIT__) {
  $pending = 0;
  foreach ($j in $jobs) { if ($j.T.IsCompleted) { if ($j.Ms -eq $null) { $j.Ms = $sw.ElapsedMilliseconds } } else { $pending++ } };
  if ($pending -eq 0) { break }; Start-Sleep -Milliseconds 20
};
$out = foreach ($j in $jobs) {
  $state = 'filtered / timeout';
  if ($j.T.IsCompleted) {
    if ($j.T.IsFaulted) {
      $e = $j.T.Exception; while ($e.InnerException) { $e = $e.InnerException };
      if ($e -is [Net.Sockets.SocketException] -and [string]$e.SocketErrorCode -eq 'ConnectionRefused') { $state = 'closed' }
    } elseif ($j.C.Connected) { $state = 'open' }
  };
  [pscustomobject]@{Port=$j.P; State=$state; Ms=$(if ($state -eq 'open') { $j.Ms } else { $null })}
};
$out | ConvertTo-Json -Compress
"""


def port_scan(host: str, ports: Optional[list] = None) -> pd.DataFrame:
    host = validate_host(host)
    ports = [int(p) for p in (ports or sorted(COMMON_TCP_PORTS))]
    # Windows reports a refused connection only after about 2 s (it retries the SYN), so wait 3.5 s
    data = _ps(_PORTS, 60, HOST=host, PORTS=",".join(map(str, ports)), WAIT=3500)
    return pd.DataFrame([{"Port": d["Port"], "Service": COMMON_TCP_PORTS.get(d["Port"], ""),
                          "State": d["State"], "LatencyMs": d.get("Ms")} for d in data or []],
                        columns=["Port", "Service", "State", "LatencyMs"])


_TLS = r"""
$r = [ordered]@{Valid=$false; Subject=$null; Issuer=$null; Expires=$null; Days=$null; Protocol=$null; Cipher=$null; Err=''};
$global:sslerr = 'None';
try {
  $c = New-Object Net.Sockets.TcpClient;
  if (-not $c.ConnectAsync('__HOST__', __PORT__).Wait(5000)) { throw 'connection timed out' };
  $cb = [Net.Security.RemoteCertificateValidationCallback]{ param($s, $cert, $chain, $e) $global:sslerr = [string]$e; $true };
  $ssl = New-Object Net.Security.SslStream($c.GetStream(), $false, $cb);
  $ssl.AuthenticateAsClient('__HOST__');
  $x = New-Object Security.Cryptography.X509Certificates.X509Certificate2($ssl.RemoteCertificate);
  $r.Subject = $x.GetNameInfo('SimpleName', $false); $r.Issuer = $x.GetNameInfo('SimpleName', $true);
  $r.Expires = $x.NotAfter.ToUniversalTime().ToString('yyyy-MM-dd');
  $r.Days = [int][math]::Floor(($x.NotAfter.ToUniversalTime() - [DateTime]::UtcNow).TotalDays);
  $r.Protocol = [string]$ssl.SslProtocol; $r.Cipher = [string]$ssl.CipherAlgorithm;
  $r.Valid = ($global:sslerr -eq 'None'); if (-not $r.Valid) { $r.Err = $global:sslerr }
} catch { $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }; $r.Err = $e.Message };
$r | ConvertTo-Json -Compress
"""


def tls_check(host: str, port: int = 443) -> pd.DataFrame:
    host, port = validate_host(host), int(port)
    d = _first(_ps(_TLS, 30, HOST=host, PORT=port))
    return pd.DataFrame([{
        "Host": host, "Port": port, "Valid": bool(d.get("Valid")), "Subject": d.get("Subject"),
        "Issuer": d.get("Issuer"), "Expires": d.get("Expires"), "DaysLeft": d.get("Days"),
        "Protocol": d.get("Protocol"), "Cipher": d.get("Cipher"),
        "Error": d.get("Err") or ("" if d else "PowerShell returned no result")}])


_HTTP = r"""
$ProgressPreference = 'SilentlyContinue';
$r = [ordered]@{Status=$null; Final=$null; Ms=$null; Server=$null; Err=''};
try {
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12;
  $sw = [Diagnostics.Stopwatch]::StartNew();
  $resp = Invoke-WebRequest -UseBasicParsing -Uri '__URL__' -TimeoutSec 5 -MaximumRedirection 5 -ErrorAction Stop;
  $r.Ms = [math]::Round($sw.Elapsed.TotalMilliseconds, 1); $r.Status = [int]$resp.StatusCode;
  $r.Server = [string]$resp.Headers['Server'];
  try { $r.Final = $resp.BaseResponse.ResponseUri.AbsoluteUri } catch { };
  if (-not $r.Final) { try { $r.Final = $resp.BaseResponse.RequestMessage.RequestUri.AbsoluteUri } catch { } }
} catch { $e = $_.Exception; if ($e.Response) { $r.Status = [int]$e.Response.StatusCode }; $r.Err = $e.Message };
$r | ConvertTo-Json -Compress
"""


def http_check(url: str) -> pd.DataFrame:
    url = url.strip()
    if "://" not in url:
        url = "https://" + url
    if not _URL_RE.fullmatch(url):
        raise ValueError(f"Invalid URL: {url!r}")
    d = _first(_ps(_HTTP, 30, URL=url))
    return pd.DataFrame([{
        "URL": url, "Status": d.get("Status"), "Final URL": d.get("Final"), "Redirects": None,
        "TimeMs": d.get("Ms"), "Server": d.get("Server") or None,
        "Error": d.get("Err") or ("" if d else "PowerShell returned no result")}])


# ---- DNS (Resolve-DnsName) -------------------------------------------
_LOOKUP = r"""
try {
  Resolve-DnsName -Name '__HOST__' -Type A_AAAA -ErrorAction Stop |
    Where-Object { [string]$_.Type -in 'A','AAAA' } |
    ForEach-Object { [pscustomobject]@{Ip=[string]$_.IPAddress; Type=[string]$_.Type} } | ConvertTo-Json -Compress
} catch { [pscustomobject]@{Err=$_.Exception.Message} | ConvertTo-Json -Compress }
"""


def lookup_fqdn_ip(fqdns: list) -> pd.DataFrame:
    rows = []
    for fqdn in fqdns:
        fqdn = validate_host(fqdn)
        data = _ps(_LOOKUP, 30, HOST=fqdn) if not re.fullmatch(r"[0-9a-fA-F:.]+", fqdn) else [{"Ip": fqdn}]
        errors = [d["Err"] for d in data or [] if d.get("Err")]
        ips = [d["Ip"] for d in data or [] if d.get("Ip")]
        if not ips:
            rows.append({"datetimestamp": _now(), "FQDN": fqdn,
                         "Error": errors[0] if errors else "no address returned"})
            continue
        info = ip_info(ips[-1])
        rows.append({"datetimestamp": _now(), "FQDN": fqdn,
                     "IPv4": "; ".join(dict.fromkeys(i for i in ips if "." in i)),
                     "IPv6": "; ".join(dict.fromkeys(i for i in ips if ":" in i)),
                     "ASN": info["asn"], "ISP": info["isp"], "Country": info["country"]})
    return pd.DataFrame(rows)


_RECORDS = r"""
function Fmt($r) { switch ([string]$r.Type) {
  'A' { $r.IPAddress } 'AAAA' { $r.IPAddress } 'CNAME' { $r.NameHost } 'NS' { $r.NameHost }
  'MX' { '' + $r.Preference + ' ' + $r.NameExchange } 'TXT' { $r.Strings -join '' }
  'SOA' { $r.PrimaryServer + ' ' + $r.NameAdministrator + ' ' + $r.SerialNumber }
  'SRV' { '' + $r.Priority + ' ' + $r.Weight + ' ' + $r.Port + ' ' + $r.NameTarget }
  default { '' } } };
$q = @(__QUERIES__);
$out = foreach ($item in $q) { $n, $t = $item -split '\|';
  try { $res = Resolve-DnsName -Name $n -Type $t -ErrorAction Stop | Where-Object { [string]$_.Type -eq $t };
        [pscustomobject]@{Name=$n; Type=$t; Recs=@($res | ForEach-Object { Fmt $_ }); Err=''} }
  catch { [pscustomobject]@{Name=$n; Type=$t; Recs=@(); Err=$_.Exception.Message} } };
$out | ConvertTo-Json -Compress -Depth 4
"""
_ROOT_TYPES = ["NS", "SOA", "MX", "TXT"]
_NAME_TYPES = ["CNAME", "A", "AAAA", "SRV"]
_EMAIL_PREFIXES = ["_spf", "google._domainkey", "_dmarc", "_mta-sts", "_smtp._tls"]


def dns_lookup(root_domain: str, sub_domain: str = "") -> pd.DataFrame:
    root_domain = validate_host(root_domain)
    if sub_domain:
        sub_domain = validate_host(sub_domain)
    name = f"{sub_domain}.{root_domain}" if sub_domain else root_domain
    queries = ([(root_domain, t) for t in _ROOT_TYPES] + [(name, t) for t in _NAME_TYPES]
               + [(f"{p}.{root_domain}", "TXT") for p in _EMAIL_PREFIXES])
    data = _ps(_RECORDS, 90, QUERIES=",".join(f"'{n}|{t}'" for n, t in queries)) or []
    by_query = {(d["Name"], d["Type"]): d for d in data}
    rows = []
    for n, t in queries:
        d = by_query.get((n, t), {})
        recs = [str(r) for r in (d.get("Recs") or []) if r != ""]
        if n.startswith(tuple(f"{p}." for p in _EMAIL_PREFIXES)):
            if recs:
                rows.append({"Record Type": f"TXT ({n.split('.')[0]})", "Records": "; ".join(recs)})
            continue
        rows.append({"Record Type": t, "Records": "; ".join(recs) if recs else f"Error: {d.get('Err') or 'NoAnswer'}"})
    return pd.DataFrame(rows)


_COMPARE = r"""
$servers = @(__SERVERS__);
$out = foreach ($s in $servers) { $sw = [Diagnostics.Stopwatch]::StartNew();
  try { $p = @{Name='__HOST__'; Type='A'; DnsOnly=$true; ErrorAction='Stop'}; if ($s) { $p.Server = $s };
        $res = Resolve-DnsName @p | Where-Object { [string]$_.Type -eq 'A' };
        [pscustomobject]@{Server=[string]$s; Ok=$true; Ans=(@($res | ForEach-Object { $_.IPAddress }) -join '; '); Ms=[math]::Round($sw.Elapsed.TotalMilliseconds, 1)} }
  catch { [pscustomobject]@{Server=[string]$s; Ok=$false; Ans=$_.Exception.GetType().Name; Ms=[math]::Round($sw.Elapsed.TotalMilliseconds, 1)} } };
$out | ConvertTo-Json -Compress
"""


def dns_compare(domain: str) -> pd.DataFrame:
    domain = validate_host(domain)
    wanted = {label: srv for label, srv in RESOLVERS.items() if not (srv and config.is_offline())}
    servers = ",".join("$null" if s is None else f"'{s}'" for s in wanted.values())
    by_server = {(d.get("Server") or None): d for d in _ps(_COMPARE, 90, HOST=domain, SERVERS=servers) or []}
    rows = []
    for label, srv in wanted.items():
        d = by_server.get(srv)
        if d:
            rows.append({"Resolver": label, "Status": "OK" if d["Ok"] else "FAIL", "Answer": d["Ans"], "TimeMs": d["Ms"]})
    return pd.DataFrame(rows)


def dns_resolve(name: str = "example.com") -> tuple:
    d = dns_compare(name)
    first = d[d["Resolver"] == "System default"]
    if first.empty:
        return False, "no result"
    row = first.iloc[0]
    return row["Status"] == "OK", f"{row['Answer']} in {row['TimeMs']:.0f} ms" if row["Status"] == "OK" else row["Answer"]


# ---- speed (Cloudflare endpoints via .NET WebClient) -----------------
_SPEED = r"""
$ProgressPreference = 'SilentlyContinue';
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12;
$r = [ordered]@{Down=$null; Up=$null; Ping=$null; Err=''};
try {
  $w = New-Object Net.WebClient; $w.Headers['User-Agent'] = 'NetTS';
  $pings = foreach ($i in 1..5) { $sw = [Diagnostics.Stopwatch]::StartNew(); $null = $w.DownloadData('__BASE__/__down?bytes=0'); $sw.Elapsed.TotalMilliseconds };
  $r.Ping = [math]::Round(($pings | Measure-Object -Minimum).Minimum, 1);
  $sw = [Diagnostics.Stopwatch]::StartNew(); $d = $w.DownloadData('__BASE__/__down?bytes=25000000');
  $r.Down = [math]::Round($d.Length * 8 / $sw.Elapsed.TotalSeconds, 2);
  $buf = New-Object byte[] 10000000; $sw = [Diagnostics.Stopwatch]::StartNew();
  $null = $w.UploadData('__BASE__/__up', 'POST', $buf);
  $r.Up = [math]::Round($buf.Length * 8 / $sw.Elapsed.TotalSeconds, 2)
} catch { $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }; $r.Err = $e.Message };
$r | ConvertTo-Json -Compress
"""


def speed_test(on_phase=None, base: str = "https://speed.cloudflare.com") -> Optional[dict]:
    """Download / upload / latency measured by the Windows host (Cloudflare endpoints)."""
    if config.is_offline():
        log.warning("Speed test skipped: offline mode (it contacts public speed-test servers).")
        return None
    (on_phase or (lambda _t: None))("Windows host: measuring (about 20-40 s)...")
    if not _URL_RE.fullmatch(base):
        raise ValueError(f"Invalid URL: {base!r}")
    d = _first(_ps(_SPEED, 150, BASE=base))
    if d.get("Err") or d.get("Down") is None or d.get("Up") is None:
        log.warning(f"Speed test on the Windows host failed: {d.get('Err') or 'no result'}")
        return None
    return {"download_bps": d["Down"], "upload_bps": d["Up"], "ping_ms": d["Ping"],
            "server": "Cloudflare (speed.cloudflare.com)", "isp": None, "ip": None,
            "method": "Cloudflare via PowerShell"}


# ---- environment checks (clock, captive portal, IPv6) ----------------
_NTP = r"""
$r = [ordered]@{Off=$null; Delay=$null; Err=''};
try {
  $u = New-Object Net.Sockets.UdpClient; $u.Client.ReceiveTimeout = 3000; $u.Connect('__SERVER__', __PORT__);
  $p = New-Object byte[] 48; $p[0] = 0x1B;
  $t1 = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0; $null = $u.Send($p, 48);
  $ep = New-Object Net.IPEndPoint([Net.IPAddress]::Any, 0); $d = $u.Receive([ref]$ep);
  $t4 = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0;
  $secs = [uint64][BitConverter]::ToUInt32([byte[]]@($d[43], $d[42], $d[41], $d[40]), 0);
  $frac = [uint64][BitConverter]::ToUInt32([byte[]]@($d[47], $d[46], $d[45], $d[44]), 0);
  $srv = $secs - 2208988800 + $frac / 4294967296.0;
  $r.Off = [math]::Round($srv - ($t1 + $t4) / 2, 4); $r.Delay = [math]::Round($t4 - $t1, 4)
} catch { $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }; $r.Err = $e.Message };
$r | ConvertTo-Json -Compress
"""


def clock_check(server: str = "pool.ntp.org", port: int = 123) -> pd.DataFrame:
    if config.is_offline():
        return _skipped("Clock vs NTP")
    d = _first(_ps(_NTP, 20, SERVER=validate_host(server), PORT=int(port)))
    if d.get("Off") is None:
        return pd.DataFrame([{"Check": "Clock vs NTP", "Result": "unavailable", "Detail": d.get("Err") or "no result"}])
    bad = abs(d["Off"]) > 5
    return pd.DataFrame([{
        "Check": "Clock vs NTP", "Result": "problem" if bad else "OK",
        "Detail": f"Offset {d['Off'] * 1000:+.0f} ms (round trip {d['Delay'] * 1000:.0f} ms)."
                  + (" A clock this far off breaks TLS, Kerberos and token logins." if bad else "")}])


_CAPTIVE = r"""
$r = [ordered]@{Code=$null; Loc=''; Err=''};
try {
  $req = [Net.HttpWebRequest]::Create('__URL__');
  $req.AllowAutoRedirect = $false; $req.Timeout = 5000;
  $resp = $req.GetResponse(); $r.Code = [int]$resp.StatusCode; $r.Loc = [string]$resp.Headers['Location']
} catch { $e = $_.Exception;
  if ($e.Response) { $r.Code = [int]$e.Response.StatusCode; $r.Loc = [string]$e.Response.Headers['Location'] } else { $r.Err = $e.Message } };
$r | ConvertTo-Json -Compress
"""


def captive_portal(url: str = "http://connectivitycheck.gstatic.com/generate_204") -> pd.DataFrame:
    if config.is_offline():
        return _skipped("Captive portal")
    if not _URL_RE.fullmatch(url):
        raise ValueError(f"Invalid URL: {url!r}")
    d = _first(_ps(_CAPTIVE, 20, URL=url))
    if d.get("Code") is None:
        return pd.DataFrame([{"Check": "Captive portal", "Result": "unavailable",
                              "Detail": (d.get("Err") or "no result")[:150]}])
    if d["Code"] == 204:
        return pd.DataFrame([{"Check": "Captive portal", "Result": "none", "Detail": "Direct internet access."}])
    return pd.DataFrame([{"Check": "Captive portal", "Result": "likely",
                          "Detail": f"HTTP {d['Code']} {d.get('Loc', '')}. Open a browser and sign in to the network."}])


_IPV6 = r"""
$r = [ordered]@{Global=$false; Reach=''; Dns=''};
try { $r.Global = [bool](@(Get-NetIPAddress -AddressFamily IPv6 -ErrorAction Stop | Where-Object { $_.IPAddress -notlike 'fe80*' -and $_.IPAddress -ne '::1' }).Count) } catch { };
try { $c = New-Object Net.Sockets.TcpClient([Net.Sockets.AddressFamily]::InterNetworkV6);
  if ($c.ConnectAsync('2606:4700:4700::1111', 443).Wait(3000) -and $c.Connected) { $r.Reach = 'reachable' } else { $r.Reach = 'not reachable (timeout)' } }
catch { $r.Reach = 'not reachable (' + $_.Exception.GetType().Name + ')' };
try { $null = Resolve-DnsName -Name ipv6.google.com -Type AAAA -DnsOnly -ErrorAction Stop; $r.Dns = 'AAAA records resolve' } catch { $r.Dns = 'AAAA lookup failed' };
$r | ConvertTo-Json -Compress
"""


def ipv6_check() -> pd.DataFrame:
    if config.is_offline():
        return _skipped("IPv6 reachability")
    d = _first(_ps(_IPV6, 30))
    has_global, reach = bool(d.get("Global")), d.get("Reach") or "unknown"
    verdict = ("IPv6 works." if has_global and reach == "reachable" else
               "No global IPv6 address: IPv4 only (normal on many networks)." if not has_global else
               "Has an IPv6 address but cannot reach the internet over it: can cause slow connections.")
    return pd.DataFrame([{"Global IPv6 address": "yes" if has_global else "no", "Internet over IPv6": reach,
                          "DNS": d.get("Dns") or "unknown", "Verdict": verdict}])


def _skipped(check: str) -> pd.DataFrame:
    return pd.DataFrame([{"Check": check, "Result": "skipped",
                          "Detail": "Offline mode: this check contacts a public server."}])


def clock_skew_vs_wsl() -> pd.DataFrame:
    """Windows clock minus WSL clock. WSL's clock often drifts after Windows sleeps or hibernates.

    WSL picks a moment a few seconds ahead; PowerShell waits (in Windows time) until it, then prints its
    clock; the reading is compared with WSL's clock right after, so start-up delay does not matter."""
    target = time.time() + 4
    script = (f"$t = {int(target * 1000)}; $sw = [Diagnostics.Stopwatch]::StartNew(); "
              "while ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() -lt $t -and $sw.ElapsedMilliseconds -lt 7000) "
              "{ Start-Sleep -Milliseconds 5 }; "
              "[pscustomobject]@{Ms=[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()} | ConvertTo-Json -Compress")
    data = winhost.powershell_json(script, 30)
    received = time.time()
    if not data or "Ms" not in data[0]:
        return pd.DataFrame([{"Check": "Windows vs WSL clock", "Result": "unavailable", "Detail": "no result from PowerShell"}])
    skew = data[0]["Ms"] / 1000 - received  # ~0 minus a little output latency when the clocks agree
    bad = abs(skew) > 2
    return pd.DataFrame([{
        "Check": "Windows vs WSL clock", "Result": "problem" if bad else "OK",
        "Detail": f"Windows is {skew:+.1f} s from WSL." + (
            " WSL's clock drifted (common after sleep). Run `sudo hwclock -s` or `wsl --shutdown`." if bad else "")}])


# ---- the object quick_diagnosis() runs against ------------------------
class WindowsBackend:
    """Same interface as diagnostics._LocalBackend, executed on the Windows host."""
    system_info = staticmethod(lambda: ({"Host Name": WINDOWS_LABEL}, winhost.adapters()))
    ping = staticmethod(ping)
    tcp_test = staticmethod(tcp_test)
    dns_resolve = staticmethod(dns_resolve)
    http_check = staticmethod(http_check)


def quick_diagnosis() -> pd.DataFrame:
    from .diagnostics import quick_diagnosis as run
    return run(WindowsBackend)

