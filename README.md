# proxy-443-check

**Before you pay for a static ISP proxy, check in 30 seconds whether it actually works for Claude / ChatGPT / Google on port 443.**

A tiny, dependency-free Python CLI. No `pip install` needed.

> 中文简介见文末 / short Chinese section at the bottom.

## Why this exists

I kept hitting the same failure when buying a cheap static ISP proxy for Claude use: the proxy connected fine, but ordinary HTTPS traffic on port 443 to `claude.ai` (and friends) was dropped, interrupted, or hit risk controls — and DNS-over-HTTPS over 443 failed too, even though DoH does not use port 53 at all. A proxy that “connects” is not the same as a proxy that works for Claude.

This tool tests exactly that, before you pay or switch a router node:

1. **Exit IP** — `https://ifconfig.me/ip` through the proxy
2. **TCP 443** — can we open port 443 to `google.com`, `chatgpt.com`, `claude.ai`, `x.com`?
3. **HTTPS GET** — do those hosts actually return HTTP 200?
4. **DNS-over-HTTPS on 443** — `https://1.1.1.1/dns-query` and `https://8.8.8.8/dns-query`
5. **UDP/53 DNS** — direct resolve (reported as INFO: many ISP proxies block it by design; it does not fail the verdict on its own)
6. **SOCKS5 remote DNS** — with `socks5h://`, is `claude.ai` resolved on the proxy side?

## What it does NOT do

- No fraud score, no IPQS / Scamalytics / AbuseIPDB lookup, no API keys.
- No router configuration (no OpenClash / PassWall / OpenWrt changes).
- No guarantee that Claude, ChatGPT, or Google will accept a given IP. A PASS means “443 works right now”; the provider can still flag the IP later.
- It does not test speed, bandwidth, or streaming.

## Install

Python 3.10+ only. No third-party dependencies — stdlib only (`argparse`, `socket`, `ssl`, `urllib`, `json`).

```bash
git clone https://github.com/<YOUR-USERNAME>/proxy-443-check.git
cd proxy-443-check
python3 proxycheck.py --help
```

## Usage

```bash
# Direct connection (no proxy) — sanity check
python3 proxycheck.py --no-proxy

# HTTP proxy
python3 proxycheck.py --proxy http://user:pass@proxy.example.com:8080

# SOCKS5 with remote DNS (recommended for Claude: the proxy resolves the hostname)
python3 proxycheck.py --proxy socks5h://user:pass@proxy.example.com:1080

# SOCKS5 with local DNS
python3 proxycheck.py --proxy socks5://user:pass@proxy.example.com:1080

# Machine-readable output, custom timeout, custom target
python3 proxycheck.py --proxy http://127.0.0.1:1080 --json --timeout 10
python3 proxycheck.py --no-proxy --target claude.ai --target google.com
```

> The proxy password is never printed. Anywhere a proxy URL is shown, the password is masked as `***`.

## Interpreting the result

| Verdict | Exit code | Meaning |
| --- | --- | --- |
| `PASS` | 0 | Core sites work on 443. Safe to *try* this proxy. |
| `WARN` | 1 | Core sites work, but a non-core host, one DoH endpoint, or UDP/53 DNS failed. Read the table before deciding. |
| `FAIL` | 2 | Exit IP, a core HTTPS host (`google.com` / `claude.ai`), or both DoH endpoints failed. **Do not pay for / do not switch to this proxy for Claude use.** |

Example (direct mode, see `examples/sample-output.md` for a real run):

```
CHECK                    RESULT     MS  DETAIL
exit_ip                  PASS      312  exit IP 203.0.113.10
tcp443_claude.ai         PASS       45  TCP 443 open
https_claude.ai          PASS      210  HTTP 200
doh_1.1.1.1              PASS      180  DoH via cloudflare-dns.com
dns_udp53                FAIL        -  no reply from 8.8.8.8:53 (UDP blocked or filtered)

VERDICT: WARN
```

## How it works (for beginners)

- **HTTP proxy:** sends a `CONNECT host:443` tunnel request, then TLS on top.
- **SOCKS5 / SOCKS5h:** implements the SOCKS5 handshake in ~100 lines of stdlib (`socks5_connect` in `proxycheck.py`). `socks5h` sends the hostname to the proxy so the proxy does the DNS lookup; plain `socks5` resolves locally first.
- **DoH endpoints** use IP literals (`1.1.1.1`, `8.8.8.8`) with an SNI override (`cloudflare-dns.com` / `dns.google`), because a certificate cannot be verified against a bare IP. Certificate verification is disabled *only* for those two DoH endpoints.

## Tests

```bash
python3 -m py_compile proxycheck.py
python3 -m pytest tests/ -q        # or: python3 -m unittest discover -s tests -v
```

Tests are offline unit tests: proxy-URL parsing, password masking, SOCKS5 handshake building/parsing, DNS query building, and verdict logic. They need no network.

## Origin

Built in December 2026 after repeatedly hitting 443 / DoH failures while buying a static ISP proxy for Claude use — a proxy would connect, yet HTTPS to `claude.ai` and other ordinary 443 sites would stall or fail, and DoH over 443 failed even though it never touches port 53. The existing general IP toolboxes are large full-stack apps; this is the narrow check I actually needed before paying $3–5 or switching a router node.

## License

MIT — see `LICENSE`.

---

## 中文简介

买静态住宅代理给 Claude 用之前，先用 30 秒验证它是不是真的能在 443 端口上打开 Claude / ChatGPT / Google，顺带测 DoH。

```bash
python3 proxycheck.py --no-proxy
python3 proxycheck.py --proxy socks5h://用户名:密码@代理地址:端口
```

`PASS` = 可以试，`WARN` = 核心能用但有次要项失败，`FAIL` = 别买 / 别切这个节点。无任何第三方依赖，密码永远不会被打印出来。
