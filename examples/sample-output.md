# Sample output — direct mode, run in this sandbox VM

Command:

```bash
python3 proxycheck.py --no-proxy --timeout 10
```

Real output (2026-12-07, sandbox VM). No proxy was used and no
credentials are involved:

```
proxycheck — static ISP proxy health check (443 / DoH)
mode: direct (no proxy)

CHECK                    RESULT      MS  DETAIL
------------------------------------------------------------------------
exit_ip                  FAIL         -  [SSL: WRONG_VERSION_NUMBER] wrong version number (_ssl.c:1000)
tcp443_google.com        PASS         1  TCP 443 open
https_google.com         FAIL         -  [SSL: WRONG_VERSION_NUMBER] wrong version number (_ssl.c:1000)
tcp443_chatgpt.com       PASS         1  TCP 443 open
https_chatgpt.com        FAIL         -  [SSL: WRONG_VERSION_NUMBER] wrong version number (_ssl.c:1000)
tcp443_claude.ai         PASS         1  TCP 443 open
https_claude.ai          FAIL         -  [SSL: WRONG_VERSION_NUMBER] wrong version number (_ssl.c:1000)
tcp443_x.com             PASS         1  TCP 443 open
https_x.com              FAIL         -  [SSL: WRONG_VERSION_NUMBER] wrong version number (_ssl.c:1000)
doh_1.1.1.1              FAIL         -  [SSL: WRONG_VERSION_NUMBER] wrong version number (_ssl.c:1000)
doh_8.8.8.8              FAIL         -  [SSL: WRONG_VERSION_NUMBER] wrong version number (_ssl.c:1000)
dns_udp53                FAIL         -  [Errno 1] Operation not permitted

VERDICT: FAIL
  PASS = safe to try this proxy for Claude/ChatGPT/Google on 443.
  WARN = core sites work, but something secondary failed — read the table.
  FAIL = do not pay for / do not switch to this proxy for Claude use.
```

Exit code: 2 (FAIL).

## Why FAIL here? Read this before judging the tool

This sandbox VM does **not** have a normal direct internet connection.
It routes outbound traffic through a transparent egress proxy
(`curl https://google.com` returns 301 and `urllib` returns 200 only
because they honour the VM's `https_proxy` environment variable;
`openssl s_client -connect google.com:443` fails with the same
`wrong version number` error as proxycheck).

So in this VM, “direct” TCP 443 opens in 1 ms to a local intercept,
but the TLS handshake receives plain HTTP instead of TLS — exactly the
kind of 443 breakage this tool is built to detect. On a normal home
network / PC, `--no-proxy` is expected to PASS (or WARN if only UDP/53
is blocked). The bad-proxy test below shows the tool behaves correctly
when the proxy itself is dead.

## Sample output — dead proxy (also a real run)

Command:

```bash
python3 proxycheck.py --proxy http://127.0.0.1:9 --timeout 5
```

Result: every check FAIL with `[Errno 111] Connection refused`,
`VERDICT: FAIL`, exit code 2, no crash, no traceback.
