"""Unit tests for proxycheck.py — no network access required."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from proxycheck import (  # noqa: E402
    Check,
    build_dns_query,
    build_socks5_auth,
    build_socks5_greeting,
    build_socks5_request,
    compute_verdict,
    mask_proxy_url,
    parse_proxy_url,
    parse_socks5_reply,
)


class TestProxyUrlParsing(unittest.TestCase):
    def test_http_with_auth(self):
        p = parse_proxy_url("http://user:secret@proxy.example.com:8080")
        self.assertEqual(p.scheme, "http")
        self.assertEqual(p.host, "proxy.example.com")
        self.assertEqual(p.port, 8080)
        self.assertEqual(p.username, "user")
        self.assertEqual(p.password, "secret")

    def test_socks5h_no_auth(self):
        p = parse_proxy_url("socks5h://127.0.0.1:1080")
        self.assertEqual(p.scheme, "socks5h")
        self.assertTrue(p.remote_dns)
        self.assertIsNone(p.username)

    def test_socks5_local_dns(self):
        p = parse_proxy_url("socks5://127.0.0.1:1080")
        self.assertFalse(p.remote_dns)

    def test_default_ports(self):
        self.assertEqual(parse_proxy_url("http://proxy.example.com").port, 8080)
        self.assertEqual(parse_proxy_url("socks5://proxy.example.com").port, 1080)

    def test_bad_scheme_rejected(self):
        with self.assertRaises(ValueError):
            parse_proxy_url("vless://proxy.example.com:443")

    def test_missing_host_rejected(self):
        with self.assertRaises(ValueError):
            parse_proxy_url("http://:8080")

    def test_bad_port_rejected(self):
        with self.assertRaises(ValueError):
            parse_proxy_url("http://proxy.example.com:99999")


class TestMasking(unittest.TestCase):
    def test_password_never_in_masked_url(self):
        masked = mask_proxy_url("http://user:hunter2@proxy.example.com:8080")
        self.assertNotIn("hunter2", masked)
        self.assertIn("***", masked)
        self.assertIn("user", masked)
        self.assertIn("proxy.example.com:8080", masked)

    def test_mask_bad_input_does_not_crash(self):
        self.assertEqual(mask_proxy_url("not a url"), "***")
        self.assertEqual(mask_proxy_url(""), "***")


class TestSocks5(unittest.TestCase):
    def test_greeting_no_auth(self):
        self.assertEqual(build_socks5_greeting(False), b"\x05\x01\x00")

    def test_greeting_with_auth(self):
        self.assertEqual(build_socks5_greeting(True), b"\x05\x01\x02")

    def test_auth_encoding(self):
        self.assertEqual(build_socks5_auth("u", "p"), b"\x01\x01u\x01p")

    def test_request_remote_dns_uses_domain(self):
        req = build_socks5_request("claude.ai", 443, remote_dns=True)
        self.assertEqual(req[:3], b"\x05\x01\x00")
        self.assertEqual(req[3], 0x03)  # domain address type
        self.assertIn(b"claude.ai", req)
        self.assertEqual(int.from_bytes(req[-2:], "big"), 443)

    def test_request_local_dns_uses_ipv4(self):
        req = build_socks5_request("93.184.216.34", 443, remote_dns=False)
        self.assertEqual(req[3], 0x01)  # IPv4 address type

    def test_parse_reply_success(self):
        self.assertEqual(parse_socks5_reply(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00"),
                         (5, 0))

    def test_parse_reply_host_unreachable(self):
        _ver, rep = parse_socks5_reply(b"\x05\x04\x00\x01\x00\x00\x00\x00\x00\x00")
        self.assertEqual(rep, 0x04)

    def test_parse_reply_truncated(self):
        with self.assertRaises(ValueError):
            parse_socks5_reply(b"\x05\x00")


class TestDnsQuery(unittest.TestCase):
    def test_query_encodes_name(self):
        q = build_dns_query("example.com")
        self.assertIn(b"example", q)
        self.assertIn(b"com", q)
        self.assertEqual(int.from_bytes(q[4:6], "big"), 1)  # QDCOUNT = 1


class TestVerdict(unittest.TestCase):
    def _checks(self, **overrides):
        base = {
            "exit_ip": "PASS",
            "https_google.com": "PASS",
            "https_claude.ai": "PASS",
            "https_chatgpt.com": "PASS",
            "https_x.com": "PASS",
            "doh_1.1.1.1": "PASS",
            "doh_8.8.8.8": "PASS",
            "dns_udp53": "PASS",
        }
        base.update(overrides)
        return [Check(name, status) for name, status in base.items()]

    def test_all_pass(self):
        self.assertEqual(compute_verdict(self._checks()), ("PASS", 0))

    def test_core_https_failure_is_fail(self):
        self.assertEqual(
            compute_verdict(self._checks(**{"https_claude.ai": "FAIL"})), ("FAIL", 2))

    def test_exit_ip_failure_is_fail(self):
        self.assertEqual(
            compute_verdict(self._checks(exit_ip="FAIL")), ("FAIL", 2))

    def test_both_doh_fail_is_fail(self):
        self.assertEqual(
            compute_verdict(self._checks(**{"doh_1.1.1.1": "FAIL", "doh_8.8.8.8": "FAIL"})),
            ("FAIL", 2))

    def test_one_doh_fail_is_warn(self):
        self.assertEqual(
            compute_verdict(self._checks(**{"doh_1.1.1.1": "FAIL"})), ("WARN", 1))

    def test_non_core_host_fail_is_warn(self):
        self.assertEqual(
            compute_verdict(self._checks(**{"https_x.com": "FAIL"})), ("WARN", 1))

    def test_dns_udp53_fail_is_warn_not_fail(self):
        # Many ISP proxies block UDP/53 by design; it must not fail the verdict.
        self.assertEqual(
            compute_verdict(self._checks(dns_udp53="FAIL")), ("WARN", 1))


if __name__ == "__main__":
    unittest.main()
