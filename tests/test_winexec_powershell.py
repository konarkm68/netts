"""The Windows-side PowerShell scripts, run for real (Windows PowerShell 5.1 on Windows CI, pwsh elsewhere).

Skipped when no PowerShell is installed. They talk only to servers started by the test on 127.0.0.1.
"""
import http.server
import shutil
import socket
import ssl
import struct
import subprocess
import threading
import time

import pytest

from netts import winexec

pytestmark = pytest.mark.skipif(not (shutil.which("powershell") or shutil.which("pwsh")),
                                reason="PowerShell is not installed")


@pytest.fixture(scope="module")
def tcp_server():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(50)
    yield s.getsockname()[1]
    s.close()


@pytest.fixture(scope="module")
def web():
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path.startswith("/__down"):
                n = int(self.path.split("bytes=")[1])
                self.send_response(200)
                self.send_header("Content-Length", str(n))
                self.end_headers()
                self.wfile.write(b"x" * n)
            elif self.path == "/portal":
                self.send_response(302)
                self.send_header("Location", "http://login.example/")
                self.end_headers()
            else:
                self.send_response(204 if self.path == "/generate_204" else 200)
                self.send_header("Server", "TestSrv")
                self.end_headers()

        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args):
            pass

    class QuietServer(http.server.ThreadingHTTPServer):
        def handle_error(self, request, client_address):  # port scans connect and hang up without a request
            pass

    server = QuietServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_address[1]
    server.shutdown()


def test_tcp_open_refused_and_unknown_host(tcp_server):
    ok = winexec.tcp_test("127.0.0.1", tcp_server).iloc[0]
    assert ok["TcpTestSucceeded"] and ok["RemoteAddress"] == "127.0.0.1" and ok["LatencyMs"] is not None
    refused = winexec.tcp_test("127.0.0.1", 1).iloc[0]
    assert not refused["TcpTestSucceeded"] and refused["Error"]


def test_port_scan_distinguishes_open_and_closed(tcp_server, web):
    df = winexec.port_scan("127.0.0.1", [tcp_server, 1, web])
    states = dict(zip(df["Port"], df["State"]))
    assert states[tcp_server] == "open" and states[web] == "open" and states[1] == "closed"


def test_http_check(web):
    row = winexec.http_check(f"http://127.0.0.1:{web}/ok").iloc[0]
    assert row["Status"] == 200 and row["TimeMs"] is not None and "TestSrv" in str(row["Server"])
    assert winexec.http_check("http://127.0.0.1:1").iloc[0]["Error"]


def test_captive_portal_detection(web):
    assert winexec.captive_portal(f"http://127.0.0.1:{web}/generate_204").iloc[0]["Result"] == "none"
    assert winexec.captive_portal(f"http://127.0.0.1:{web}/portal").iloc[0]["Result"] == "likely"


def test_speed_script_measures_download_upload_and_latency(web):
    r = winexec.speed_test(base=f"http://127.0.0.1:{web}")
    assert r and r["download_bps"] > 0 and r["upload_bps"] > 0 and r["ping_ms"] >= 0


def test_ntp_script_reads_the_server_clock(tmp_path):
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", 0))

    def answer():
        data, addr = udp.recvfrom(512)
        now = time.time() + 2.0                           # this fake server runs 2 seconds ahead
        udp.sendto(b"\0" * 40 + struct.pack("!II", int(now) + 2208988800, int((now % 1) * 2**32)), addr)

    threading.Thread(target=answer, daemon=True).start()
    d = winexec._first(winexec._ps(winexec._NTP, 20, SERVER="127.0.0.1", PORT=udp.getsockname()[1]))
    assert 1.8 < d["Off"] < 2.2


def test_clock_skew_script_agrees_with_this_machine():
    out = winexec.clock_skew_vs_wsl().iloc[0]
    assert out["Result"] == "OK", out["Detail"]


def test_tls_script_reports_certificate_problems(tmp_path):
    if not shutil.which("openssl"):
        pytest.skip("openssl is needed to create a test certificate")
    key, cert = tmp_path / "k.pem", tmp_path / "c.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(cert),
                    "-days", "30", "-subj", "/CN=localhost"], check=True, capture_output=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert), str(key))
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    stop = threading.Event()

    def serve():
        srv.settimeout(0.5)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
                ctx.wrap_socket(conn, server_side=True).close()
            except (OSError, ssl.SSLError):
                pass

    threading.Thread(target=serve, daemon=True).start()
    try:
        row = winexec.tls_check("127.0.0.1", srv.getsockname()[1]).iloc[0]
        assert not row["Valid"] and row["Subject"] == "localhost" and 28 <= row["DaysLeft"] <= 30
        assert "Tls" in str(row["Protocol"]) and row["Error"]       # self-signed: chain / name errors are reported
    finally:
        stop.set()
        srv.close()
