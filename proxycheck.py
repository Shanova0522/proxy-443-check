#!/usr/bin/env python3
"""
proxycheck.py — a tiny, dependency-free proxy health checker.

Before you pay $3-5 for a static ISP proxy (or switch a router node to it),
check in ~30 seconds whether the proxy actually works for the sites that
matter: Google, ChatGPT, Claude and X on HTTPS port 443, plus DNS-over-HTTPS
on 443. That is the exact failure mode this tool was built to catch: a proxy
that connects, but drops or blocks ordinary 443 traffic.

Stdlib only. Python 3.10+.

Usage:
    python proxycheck.py --no-proxy
    python proxycheck.py --proxy http://user:pass@host:port
    python proxycheck.py --proxy socks5h://user:pass@host:port
    python proxycheck.py --proxy socks5://user:pass@host:port --json
    python proxycheck.py --proxy http://127.0.0.1:1080 --timeout 10

Exit codes: 0 = PASS, 1 = WARN, 2 = FAIL.
The proxy password is never printed; it is always shown as ***.
"""

from __future__ import annotations

import argparse
import base64
import json
import socket
import ssl
import sys
import time
import urllib.parse
from dataclasses import dataclass, field

__version__ = "0.1.0"

DEFAULT_HOSTS = ["google.com", "chatgpt.com", "claude.ai", "x.com"]
CORE_HOSTS = ["google.com", "claude.ai"]
DOH_ENDPOINTS = [
    ("1.1.1.1", "cloudflare-dns.com"),
    ("8.8.8.8", "dns.google"),
]
DNS_SERVER = "8.8.8.8"


# ---------------------------------------------------------------------------
# Proxy URL parsing / masking (pure, unit-tested)
# ---------------------------------------------------------------------------

SUPPORTED_SCHEMES = {"http", "https", "socks5", "socks5h"}


@dataclass
class Proxy:
    scheme: str
    host: str
    port: int
    username: str | None = None
    password: str | None = None

    @property
    def masked(self) -> str:
        """Proxy URL with the password replaced by *** (or no password)."""
        auth = ""
        if self.username:
            auth = self.username + ":***@" if self.password else self.username + "@"
        return f"{self.scheme}://{auth}{self.host}:{self.port}"

    @property
    def is_socks(self) -> bool:
        return self.scheme in ("socks5", "socks5h")

    @property
    def remote_dns(self) -> bool:
        """socks5h resolves the destination hostname on the proxy side."""
        return self.scheme == "socks5h"


def parse_proxy_url(url: str) -> Proxy:
    """Parse a proxy URL. Raises ValueError on anything unsupported."""
    if not url or not isinstance(url, str):
        raise ValueError("proxy URL must be a non-empty string")
    parsed = urllib.parse.urlparse(url.strip())
    scheme = (parsed.scheme or "").lower()
    if scheme not in SUPPORTED_SCHEMES:
        raise ValueError(
            f"unsupported proxy scheme {scheme!r}; "
            f"expected one of: {', '.join(sorted(SUPPORTED_SCHEMES))}"
        )
    host = parsed.hostname
    if not host:
        raise ValueError("proxy URL is missing a host")
    port = parsed.port  # raises ValueError itself on a bad port
    if port is None:
        port = 8080 if scheme in ("http", "https") else 1080
    if not 1 <= port <= 65535:
        raise ValueError(f"proxy port out of range: {port}")
    username = urllib.parse.unquote(parsed.username) if parsed.username else None
    password = urllib.parse.unquote(parsed.password) if parsed.password else None
    return Proxy(scheme=scheme, host=host, port=port,
                 username=username, password=password)


def mask_proxy_url(url: str) -> str:
    """Return a proxy URL with any password masked. Never raises on bad input."""
    try:
        return parse_proxy_url(url).masked
    except Exception:
        return "***"


def mask_secret(text: str, proxy: Proxy | None) -> str:
    """Remove a proxy password from an arbitrary string, if present."""
    if proxy and proxy.password and proxy.password in text:
        return text.replace(proxy.password, "***")
    return text


# ---------------------------------------------------------------------------
# SOCKS5 — minimal stdlib implementation (pure builders, unit-tested)
# ---------------------------------------------------------------------------

def build_socks5_greeting(with_auth: bool) -> bytes:
    """Client greeting: version 5, 1 method (0x00 no-auth, or 0x02 user/pass)."""
    return bytes([0x05, 0x01, 0x02 if with_auth else 0x00])


def build_socks5_auth(username: str, password: str) -> bytes:
    """Username/password sub-negotiation (RFC 1929)."""
    u = username.encode("utf-8")
    p = password.encode("utf-8")
    if len(u) > 255 or len(p) > 255:
        raise ValueError("SOCKS5 username/password must be at most 255 bytes")
    return bytes([0x01, len(u)]) + u + bytes([len(p)]) + p


def build_socks5_request(host: str, port: int, remote_dns: bool) -> bytes:
    """
    CONNECT request. With remote DNS (socks5h) the hostname is sent as-is
    (address type 0x03); otherwise the host must already be an IP address.
    """
    if remote_dns:
        h = host.encode("utf-8")
        if len(h) > 255:
            raise ValueError("hostname too long for SOCKS5")
        addr = bytes([0x03, len(h)]) + h
    else:
        # socks5 (local DNS): caller must have resolved the host first.
        raw = socket.inet_aton(host)
        addr = bytes([0x01]) + raw
    return bytes([0x05, 0x01, 0x00]) + addr + port.to_bytes(2, "big")


def parse_socks5_reply(data: bytes) -> tuple[int, int]:
    """
    Parse a SOCKS5 reply header. Returns (version, reply_code).
    0x00 = success, 0x04 = host unreachable, 0x05 = connection refused, etc.
    Raises ValueError on a truncated / malformed reply.
    """
    if len(data) < 4:
        raise ValueError("truncated SOCKS5 reply")
    ver, rep = data[0], data[1]
    if ver != 0x05:
        raise ValueError(f"unexpected SOCKS5 version: {ver}")
    return ver, rep


SOCKS5_ERRORS = {
    0x01: "general SOCKS server failure",
    0x02: "connection not allowed by ruleset",
    0x03: "network unreachable",
    0x04: "host unreachable (often: remote DNS failed on the proxy)",
    0x05: "connection refused",
    0x06: "TTL expired",
    0x07: "command not supported",
    0x08: "address type not supported",
}


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


def socks5_connect(proxy: Proxy, dest_host: str, dest_port: int,
                   timeout: float) -> socket.socket:
    """Open a TCP connection to dest via a SOCKS5 proxy. Returns the socket."""
    sock = socket.create_connection((proxy.host, proxy.port), timeout=timeout)
    try:
        with_auth = bool(proxy.username)
        sock.sendall(build_socks5_greeting(with_auth))
        method = _recv_exact(sock, 2)
        if len(method) < 2 or method[0] != 0x05:
            raise OSError("bad SOCKS5 greeting reply from proxy")
        if method[1] == 0x02:
            if not proxy.username:
                raise OSError("proxy asked for auth but no username was given")
            sock.sendall(build_socks5_auth(proxy.username, proxy.password or ""))
            auth_reply = _recv_exact(sock, 2)
            if len(auth_reply) < 2 or auth_reply[1] != 0x00:
                raise OSError("SOCKS5 username/password authentication failed")
        elif method[1] != 0x00:
            raise OSError(f"proxy offered no acceptable SOCKS5 auth method (0x{method[1]:02x})")

        host_for_request = dest_host
        if not proxy.remote_dns:
            # Resolve locally, then send the IP to the proxy.
            host_for_request = socket.getaddrinfo(
                dest_host, dest_port, socket.AF_INET, socket.SOCK_STREAM
            )[0][4][0]
        sock.sendall(build_socks5_request(host_for_request, dest_port,
                                          proxy.remote_dns))
        header = _recv_exact(sock, 4)
        _ver, rep = parse_socks5_reply(header)
        if rep != 0x00:
            detail = SOCKS5_ERRORS.get(rep, f"unknown error 0x{rep:02x}")
            raise OSError(f"SOCKS5 CONNECT failed: {detail}")
        # Consume the bound address (variable length) so the stream is clean.
        atyp = header[3]
        if atyp == 0x01:
            _recv_exact(sock, 4 + 2)
        elif atyp == 0x03:
            n = _recv_exact(sock, 1)
            _recv_exact(sock, (n[0] if n else 0) + 2)
        elif atyp == 0x04:
            _recv_exact(sock, 16 + 2)
        return sock
    except Exception:
        sock.close()
        raise


# ---------------------------------------------------------------------------
# Plain TCP / TLS helpers (proxy-aware)
# ---------------------------------------------------------------------------

def _http_proxy_connect(proxy: Proxy, dest_host: str, dest_port: int,
                       timeout: float) -> socket.socket:
    """CONNECT tunnel through an HTTP(S) proxy. Returns the raw socket."""
    sock = socket.create_connection((proxy.host, proxy.port), timeout=timeout)
    try:
        lines = [
            f"CONNECT {dest_host}:{dest_port} HTTP/1.1",
            f"Host: {dest_host}:{dest_port}",
        ]
        if proxy.username:
            creds = base64.b64encode(
                f"{proxy.username}:{proxy.password or ''}".encode()
            ).decode()
            lines.append(f"Proxy-Authorization: Basic {creds}")
        lines += ["Proxy-Connection: keep-alive", "", ""]
        sock.sendall("\r\n".join(lines).encode())
        buf = b""
        while b"\r\n\r\n" not in buf and len(buf) < 8192:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf += chunk
        status_line = buf.split(b"\r\n", 1)[0].decode("iso-8859-1", "replace")
        if " 200 " not in f" {status_line} " and not status_line.endswith(" 200"):
            raise OSError(f"HTTP proxy CONNECT failed: {status_line}")
        return sock
    except Exception:
        sock.close()
        raise


def open_tcp(dest_host: str, dest_port: int, proxy: Proxy | None,
             timeout: float) -> socket.socket:
    """Open a plain TCP connection, via proxy if one is given."""
    if proxy is None:
        return socket.create_connection((dest_host, dest_port), timeout=timeout)
    if proxy.is_socks:
        return socks5_connect(proxy, dest_host, dest_port, timeout)
    return _http_proxy_connect(proxy, dest_host, dest_port, timeout)


def open_tls(dest_host: str, dest_port: int, proxy: Proxy | None,
             timeout: float, sni: str | None = None,
             verify: bool = True) -> ssl.SSLSocket:
    """Open a TLS connection, via proxy if one is given."""
    raw = open_tcp(dest_host, dest_port, proxy, timeout)
    try:
        ctx = ssl.create_default_context() if verify else ssl._create_unverified_context()
        return ctx.wrap_socket(raw, server_hostname=sni or dest_host)
    except Exception:
        raw.close()
        raise


def _read_http_response(sock_file, timeout: float) -> tuple[int, bytes]:
    """Read one HTTP/1.x response from a buffered file object."""
    status_line = sock_file.readline(65536).decode("iso-8859-1", "replace").strip()
    parts = status_line.split()
    if len(parts) < 2 or not parts[1].isdigit():
        raise OSError(f"invalid HTTP response: {status_line!r}")
    status = int(parts[1])
    headers: dict[str, str] = {}
    while True:
        line = sock_file.readline(65536).decode("iso-8859-1", "replace")
        if line in ("\r\n", "\n", ""):
            break
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.strip().lower()] = value.strip()
    body = b""
    if headers.get("transfer-encoding", "").lower() == "chunked":
        while True:
            size_line = sock_file.readline(65536).decode("ascii", "replace").strip()
            try:
                size = int(size_line.split(";")[0], 16)
            except ValueError:
                break
            if size == 0:
                sock_file.readline(65536)
                break
            body += sock_file.read(size)
            sock_file.readline(65536)
            if len(body) > 1_000_000:
                break
    elif "content-length" in headers:
        try:
            body = sock_file.read(int(headers["content-length"]))
        except ValueError:
            body = b""
    else:
        # No length: read until the server closes (bounded by the timeout).
        try:
            while len(body) < 1_000_000:
                chunk = sock_file.read(65536)
                if not chunk:
                    break
                body += chunk
        except (socket.timeout, TimeoutError):
            pass
    return status, body


def https_get(host: str, path: str, proxy: Proxy | None, timeout: float,
              sni: str | None = None, verify: bool = True,
              extra_headers: dict[str, str] | None = None
              ) -> tuple[int, bytes, float]:
    """One HTTPS GET. Returns (status, body, latency_ms)."""
    start = time.monotonic()
    sock = open_tls(host, 443, proxy, timeout, sni=sni, verify=verify)
    try:
        sock.settimeout(timeout)
        headers = {
            "Host": sni or host,
            "User-Agent": f"proxycheck/{__version__}",
            "Accept": "*/*",
            "Connection": "close",
        }
        if extra_headers:
            headers.update(extra_headers)
        request = (
            f"GET {path} HTTP/1.1\r\n"
            + "".join(f"{k}: {v}\r\n" for k, v in headers.items())
            + "\r\n"
        )
        sock.sendall(request.encode())
        status, body = _read_http_response(sock.makefile("rb"), timeout)
        return status, body, (time.monotonic() - start) * 1000
    finally:
        try:
            sock.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# DNS over port 53 (UDP, direct — INFO only)
# ---------------------------------------------------------------------------

def build_dns_query(name: str, txid: int = 0x1234) -> bytes:
    """Minimal DNS A-query for `name` (pure, unit-tested)."""
    header = txid.to_bytes(2, "big") + bytes([0x01, 0x00, 0x00, 0x01,
                                              0x00, 0x00, 0x00, 0x00,
                                              0x00, 0x00])
    qname = b"".join(
        bytes([len(part)]) + part.encode() for part in name.split(".")
    ) + b"\x00"
    return header + qname + (1).to_bytes(2, "big") + (1).to_bytes(2, "big")


def dns_udp_check(name: str = "example.com", timeout: float = 5.0) -> tuple[bool, str]:
    """Resolve `name` via UDP/53 to 8.8.8.8. Returns (ok, detail)."""
    try:
        query = build_dns_query(name)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        try:
            sock.sendto(query, (DNS_SERVER, 53))
            data, _ = sock.recvfrom(2048)
        finally:
            sock.close()
        if len(data) < 12 or data[0:2] != query[0:2]:
            return False, "reply did not match the query"
        answers = int.from_bytes(data[6:8], "big")
        return True, f"{answers} answer(s) for {name}"
    except (socket.timeout, TimeoutError):
        return False, f"no reply from {DNS_SERVER}:53 (UDP blocked or filtered)"
    except OSError as exc:
        return False, str(exc)


# ---------------------------------------------------------------------------
# Checks + verdict (pure verdict logic, unit-tested)
# ---------------------------------------------------------------------------

@dataclass
class Check:
    name: str
    status: str  # PASS / FAIL / INFO / SKIP
    detail: str = ""
    latency_ms: float | None = None

    def as_dict(self) -> dict:
        return {"name": self.name, "status": self.status,
                "detail": self.detail,
                "latency_ms": round(self.latency_ms, 1) if self.latency_ms is not None else None}


def compute_verdict(checks: list[Check]) -> tuple[str, int]:
    """
    PASS (0): every fatal check passed.
    WARN (1): core checks passed, but a non-core host, one DoH endpoint,
              or UDP/53 DNS failed.
    FAIL (2): exit IP, a core HTTPS host, or both DoH endpoints failed.
    """
    by_name = {c.name: c for c in checks}

    def failed(name: str) -> bool:
        return by_name.get(name) is not None and by_name[name].status == "FAIL"

    exit_ip = by_name.get("exit_ip")
    if exit_ip is not None and exit_ip.status == "FAIL":
        return "FAIL", 2
    if any(failed(f"https_{h}") for h in CORE_HOSTS):
        return "FAIL", 2
    doh = [c for c in checks if c.name.startswith("doh_")]
    if doh and all(c.status == "FAIL" for c in doh):
        return "FAIL", 2
    if any(c.status == "FAIL" for c in checks):
        return "WARN", 1
    dns = by_name.get("dns_udp53")
    if dns is not None and dns.status == "FAIL":
        return "WARN", 1
    return "PASS", 0


def run_checks(proxy: Proxy | None, hosts: list[str],
               timeout: float) -> list[Check]:
    checks: list[Check] = []

    # 1. Exit IP
    try:
        status, body, ms = https_get("ifconfig.me", "/ip", proxy, timeout)
        ip = body.decode("utf-8", "replace").strip()
        if status == 200 and ip:
            checks.append(Check("exit_ip", "PASS", f"exit IP {ip}", ms))
        else:
            checks.append(Check("exit_ip", "FAIL", f"HTTP {status}", ms))
    except Exception as exc:
        checks.append(Check("exit_ip", "FAIL", mask_secret(str(exc), proxy)))

    # 2. TCP 443 + 3. HTTPS GET, per host
    for host in hosts:
        try:
            start = time.monotonic()
            sock = open_tcp(host, 443, proxy, timeout)
            sock.close()
            ms = (time.monotonic() - start) * 1000
            checks.append(Check(f"tcp443_{host}", "PASS", "TCP 443 open", ms))
        except Exception as exc:
            checks.append(Check(f"tcp443_{host}", "FAIL",
                                mask_secret(str(exc), proxy)))
        try:
            status, _body, ms = https_get(host, "/", proxy, timeout)
            if 200 <= status < 400:
                checks.append(Check(f"https_{host}", "PASS", f"HTTP {status}", ms))
            else:
                checks.append(Check(f"https_{host}", "FAIL", f"HTTP {status}", ms))
        except Exception as exc:
            checks.append(Check(f"https_{host}", "FAIL",
                                mask_secret(str(exc), proxy)))

    # 4. DNS-over-HTTPS on 443 (IP literal + SNI override; cert not verifiable
    #    against a bare IP, so verification is off for these two endpoints only)
    for ip, sni in DOH_ENDPOINTS:
        name = f"doh_{ip}"
        try:
            status, body, ms = https_get(
                ip, "/dns-query?name=example.com&type=A", proxy, timeout,
                sni=sni, verify=False,
                extra_headers={"Accept": "application/dns-json"},
            )
            if status == 200 and b"example.com" in body:
                checks.append(Check(name, "PASS", f"DoH via {sni}", ms))
            else:
                checks.append(Check(name, "FAIL", f"HTTP {status}", ms))
        except Exception as exc:
            checks.append(Check(name, "FAIL", mask_secret(str(exc), proxy)))

    # 5. UDP/53 DNS (direct, INFO — many ISP proxies block it by design)
    ok, detail = dns_udp_check(timeout=min(timeout, 5.0))
    checks.append(Check("dns_udp53", "PASS" if ok else "FAIL", detail))

    # 6. SOCKS5 remote-DNS behaviour (only meaningful for socks5h://)
    if proxy is not None and proxy.scheme == "socks5h":
        tcp = next((c for c in checks if c.name == "tcp443_claude.ai"), None)
        if tcp is not None:
            if tcp.status == "PASS":
                checks.append(Check("socks5h_remote_dns", "PASS",
                                    "claude.ai resolved by the proxy (remote DNS)"))
            else:
                checks.append(Check("socks5h_remote_dns", "FAIL",
                                    f"remote resolve failed: {tcp.detail}"))
    elif proxy is not None and proxy.scheme == "socks5":
        checks.append(Check("socks5h_remote_dns", "SKIP",
                            "socks5:// resolves locally; use socks5h:// to test remote DNS"))

    return checks


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

def render_human(checks: list[Check], verdict: str, proxy: Proxy | None,
                 direct: bool) -> str:
    lines = [
        "proxycheck — static ISP proxy health check (443 / DoH)",
        f"mode: {'direct (no proxy)' if direct else 'via ' + (proxy.masked if proxy else '?')}",
        "",
        f"{'CHECK':<24} {'RESULT':<6} {'MS':>7}  DETAIL",
        "-" * 72,
    ]
    for c in checks:
        ms = f"{c.latency_ms:.0f}" if c.latency_ms is not None else "-"
        lines.append(f"{c.name:<24} {c.status:<6} {ms:>7}  {c.detail}")
    lines += ["", f"VERDICT: {verdict}",
              "  PASS = safe to try this proxy for Claude/ChatGPT/Google on 443.",
              "  WARN = core sites work, but something secondary failed — read the table.",
              "  FAIL = do not pay for / do not switch to this proxy for Claude use."]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="proxycheck",
        description="Check whether a static ISP proxy really works for "
                    "Claude / ChatGPT / Google on HTTPS port 443 (incl. DoH).",
    )
    parser.add_argument("--proxy", metavar="URL",
                        help="e.g. http://user:pass@host:port, "
                             "socks5h://user:pass@host:port, socks5://host:port")
    parser.add_argument("--no-proxy", action="store_true",
                        help="check the direct connection (no proxy)")
    parser.add_argument("--target", action="append", metavar="HOST",
                        help="host to check instead of the defaults "
                             "(repeatable, e.g. --target claude.ai)")
    parser.add_argument("--timeout", type=float, default=10.0,
                        help="per-check timeout in seconds (default: 10)")
    parser.add_argument("--json", action="store_true",
                        help="machine-readable JSON output")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = parser.parse_args(argv)

    if args.proxy and args.no_proxy:
        parser.error("--proxy and --no-proxy cannot be used together")
    if not args.proxy and not args.no_proxy:
        parser.error("give --proxy URL or --no-proxy")
    if args.timeout <= 0:
        parser.error("--timeout must be positive")

    proxy: Proxy | None = None
    if args.proxy:
        try:
            proxy = parse_proxy_url(args.proxy)
        except ValueError as exc:
            parser.error(str(exc))

    hosts = args.target if args.target else list(DEFAULT_HOSTS)
    checks = run_checks(proxy, hosts, args.timeout)
    verdict, code = compute_verdict(checks)

    if args.json:
        payload = {
            "tool": "proxycheck",
            "version": __version__,
            "verdict": verdict,
            "proxy": proxy.masked if proxy else None,
            "direct": proxy is None,
            "checks": [c.as_dict() for c in checks],
        }
        print(json.dumps(payload, indent=2))
    else:
        print(render_human(checks, verdict, proxy, proxy is None))
    return code


if __name__ == "__main__":
    sys.exit(main())
